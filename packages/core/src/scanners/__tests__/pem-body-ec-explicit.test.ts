import { createPrivateKey } from 'crypto';
import { SecretScanner } from '../secret-scanner';
import { ecExplicitBody, ecP256Body, randomBody, testBytes, type ExplicitCurve } from './pem-test-bodies';

/**
 * Issue 299. An EC private key written with explicit curve parameters (`openssl
 * ecparam -genkey -param_enc explicit`) carries the curve's public constants in
 * its body. Their long runs of `ff` and `00` bytes (the P-256 prime is
 * `ffffffff00000001...`) put repeated 6-grams in the base64, so on the second
 * PEM path (folded under 40 columns) the body failed the 6-gram variety test of
 * `looksLikeKeyMaterial` and was never reported, with no marker in it at all.
 * The same key at 64 columns was reported by the 1.13.4 rule.
 */

const scanner = new SecretScanner({});
const reported = (text: string): boolean => scanner.scanContent(text, { filePath: '/r/x.txt' }).some(m => m.type === 'ssh-private-key');

const fold = (s: string, n: number): string[] => s.match(new RegExp(`.{1,${n}}`, 'g')) ?? [];
const armor = (label: string, lines: string[], footer = true): string => {
  const hdr = `-----BEGIN ${label}PRIVATE KEY-----`;
  return [hdr, ...lines, ...(footer ? [`-----END ${label}PRIVATE KEY-----`] : [])].join('\n') + '\n';
};
function unevenFold(b64: string): string[] {
  const lines: string[] = [];
  let seed = 7;
  for (let i = 0; i < b64.length; ) {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    const n = 20 + ((seed >> 8) % 20);
    lines.push(b64.slice(i, i + n));
    i += n;
  }
  return lines;
}

const CURVES: Array<[ExplicitCurve, string]> = [
  ['prime256v1', 'P-256'],
  ['secp256k1', 'secp256k1'],
  ['secp384r1', 'P-384'],
  ['secp521r1', 'P-521'],
];
const TYPES: Array<['sec1' | 'pkcs8', string]> = [
  ['sec1', 'EC '],
  ['pkcs8', ''],
];
const KEYS = CURVES.flatMap(([curve, crv]) => TYPES.map(([type, label]): [string, ExplicitCurve, string, 'sec1' | 'pkcs8', string] => [`${curve} ${type}`, curve, crv, type, label]));

describe('issue 299: the fixed explicit-parameter keys are real keys', () => {
  it.each(KEYS)('%s parses as an EC key on its curve and carries explicit parameters', (_name, curve, crv, type) => {
    const der = Buffer.from(ecExplicitBody(1, curve, type), 'base64');
    const key = createPrivateKey({ key: der, format: 'der', type });
    expect(key.asymmetricKeyType).toBe('ec');
    expect(key.export({ format: 'jwk' }).crv).toBe(crv);
    // The prime-field OID (1.2.840.10045.1.1) sits only in explicit parameters, never in a named-curve key.
    expect(der.includes(Buffer.from('06072a8648ce3d0101', 'hex'))).toBe(true);
  });
});

describe('issue 299: an EC key with explicit curve parameters is reported at every narrow width', () => {
  it.each(KEYS)('%s, widths 8 to 39 with a footer, 14 to 39 without, and an uneven fold', (_name, curve, _crv, type, label) => {
    const b64 = ecExplicitBody(1, curve, type);
    const missed: string[] = [];
    for (let w = 8; w <= 39; w++) {
      if (!reported(armor(label, fold(b64, w)))) missed.push(`${w}`);
      // Under 14 columns without a footer is declined by design (see placeholder.ts).
      if (w >= 14 && !reported(armor(label, fold(b64, w), false))) missed.push(`${w} without a footer`);
    }
    if (!reported(armor(label, unevenFold(b64)))) missed.push('uneven');
    expect(missed).toEqual([]);
  });

  // The curve's constants also fill whole lines with `/` and `A`, which are not
  // mixed case: on these seeds (found by a search over seeds 1 to 150 of every
  // curve and type above) half or fewer of the first 24 lines were mixed, which
  // the mixed-line test of the second path declines.
  it.each([
    ['secp521r1 sec1 seed 4', 'secp521r1', 4, [16, 17]],
    ['secp521r1 sec1 seed 18', 'secp521r1', 18, [17, 18]],
    ['secp256k1 sec1 seed 133', 'secp256k1', 133, [16]],
  ] as Array<[string, ExplicitCurve, number, number[]]>)('%s, at the widths where few lines are mixed', (_name, curve, seed, widths) => {
    for (const w of widths) expect(reported(armor('EC ', fold(ecExplicitBody(seed, curve, 'sec1'), w)))).toBe(true);
  });

  it.each(KEYS)('%s at 64 columns is reported, as before', (_name, curve, _crv, type, label) => {
    expect(reported(armor(label, fold(ecExplicitBody(1, curve, type), 64)))).toBe(true);
  });
});

describe('issue 304: quoted, commented and plus-continued explicit-parameter folds are reported', () => {
  const HDR = (label: string): string => `-----BEGIN ${label}PRIVATE KEY-----`;
  const FTR = (label: string): string => `-----END ${label}PRIVATE KEY-----`;
  type Form = (label: string, lines: string[], footer: boolean) => string;
  const FORMS: Array<[string, Form]> = [
    ['a double-quoted concatenation with \\n escapes', (label, ls, footer) => [`const k = "${HDR(label)}\\n" +`, ...ls.map(l => `  "${l}\\n" +`), footer ? `  "${FTR(label)}\\n";` : '  "";'].join('\n') + '\n'],
    ['a single-quoted concatenation with \\n escapes', (label, ls, footer) => [`const k = '${HDR(label)}\\n' +`, ...ls.map(l => `  '${l}\\n' +`), footer ? `  '${FTR(label)}\\n';` : "  '';"].join('\n') + '\n'],
    ['a Python implicit concatenation', (label, ls, footer) => [`k = ("${HDR(label)}\\n"`, ...ls.map(l => `     "${l}\\n"`), ...(footer ? [`     "${FTR(label)}\\n"`] : []), '     )'].join('\n') + '\n'],
    ['a Python bytes concatenation', (label, ls, footer) => [`k = (b"${HDR(label)}\\n"`, ...ls.map(l => `     b"${l}\\n"`), ...(footer ? [`     b"${FTR(label)}\\n"`] : []), '     )'].join('\n') + '\n'],
    ['a concatenation without escapes', (label, ls, footer) => [`const k = "${HDR(label)}" +`, ...ls.map(l => `  "${l}" +`), footer ? `  "${FTR(label)}";` : '  "";'].join('\n') + '\n'],
    ['a JSON array of lines', (label, ls, footer) => [`["${HDR(label)}",`, ...ls.map(l => `  "${l}",`), footer ? `  "${FTR(label)}"]` : '  ""]'].join('\n') + '\n'],
    ['a trailing " +" continuation', (label, ls, footer) => [HDR(label), ...ls.map(l => `  ${l}\\n +`), ...(footer ? [FTR(label)] : [])].join('\n') + '\n'],
    ['a "# " comment on every line', (label, ls, footer) => [`# ${HDR(label)}`, ...ls.map(l => `# ${l}`), ...(footer ? [`# ${FTR(label)}`] : [])].join('\n') + '\n'],
    ['a "// " comment on every line', (label, ls, footer) => [`// ${HDR(label)}`, ...ls.map(l => `// ${l}`), ...(footer ? [`// ${FTR(label)}`] : [])].join('\n') + '\n'],
  ];

  // Every one of these forms is now reported at every width from 8 to 39 with a
  // footer (14 to 39 without one, as for the plain form) on the fixed keys.
  // 1.15.3 missed the quoted forms wherever a fold line opened with `//`, the
  // continuation form wherever the body ended before its last ` +`, and the
  // commented forms at 8 and 9 columns, where a line is only `/`.
  it.each(KEYS)('%s, every form, widths 8 to 39 with a footer and 14 to 39 without', (_name, curve, _crv, type, label) => {
    const b64 = ecExplicitBody(1, curve, type);
    const missed: string[] = [];
    for (const [form, make] of FORMS) {
      for (let w = 8; w <= 39; w++) {
        if (!reported(make(label, fold(b64, w), true))) missed.push(`${form} at ${w}`);
        if (w >= 14 && !reported(make(label, fold(b64, w), false))) missed.push(`${form} at ${w} without a footer`);
      }
    }
    expect(missed).toEqual([]);
  });

  it('a quoted line that opens with // is read with its slashes as base64', () => {
    const b64 = ecExplicitBody(1, 'prime256v1', 'sec1');
    const w = [...Array(32).keys()].map(i => i + 8).find(n => fold(b64, n).some(l => l.startsWith('//') && !/^[+/]+$/.test(l)));
    expect(w).toBeDefined();
    expect(reported(FORMS[0][1]('EC ', fold(b64, w!), true))).toBe(true);
  });

  it('a named-curve key and an RSA key in the same quoted forms stay reported', () => {
    for (const [, make] of FORMS) {
      expect(reported(make('EC ', fold(ecP256Body(1), 32), true))).toBe(true);
      expect(reported(make('RSA ', fold(randomBody(1200, 1), 32), true))).toBe(true);
    }
  });

  // A last line of only `+` or `/` is still a character a fold left alone when
  // nothing says it is concatenation syntax. 1.15.3 reported these; the change
  // reverted in pull request 306 did not report the quoted ones without a footer.
  it('a fold whose last line is a lone + or / is still a body, bare and with each line quoted', () => {
    for (const last of ['+', '/']) {
      const lines = fold(`${randomBody(63, 1)}${last}`, 21);
      expect(lines[lines.length - 1]).toBe(last);
      for (const footer of [true, false]) {
        expect(reported(armor('', lines, footer))).toBe(true);
        expect(reported(armor('', lines.map(l => `"${l}"`), footer))).toBe(true);
      }
    }
  });

  it('an explicit EC key whose last fold line is a lone + is still reported', () => {
    const lines = fold(ecExplicitBody(58, 'secp256k1', 'pkcs8'), 19);
    expect(lines[lines.length - 1]).toBe('+');
    expect(reported(armor('', lines))).toBe(true);
  });
});

describe('issue 304: quoted // lines in documentation stay silent', () => {
  const HDR = '-----BEGIN EC PRIVATE KEY-----';
  it.each([
    ['comments quoted inside a string', [`x = "${HDR}\\n" +`, '  "// your key here\\n" +', '  "// goes on these lines\\n";'].join('\n') + '\n'],
    ['quoted URLs after a label', [`const label = '${HDR}';`, 'const a = "//cdn.example.com/script.js";', 'const b = "//cdn.example.com/style.css";'].join('\n') + '\n'],
    ['a banner of slashes after a label', [`// ${HDR}`, '////////////////////////////////', '// see docs/keys.md', '////////////////////////////////'].join('\n') + '\n'],
    ['quoted filler that opens with //', [`k = ("${HDR}\\n"`, ...Array.from({ length: 8 }, () => '     "//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\\n"'), '     )'].join('\n') + '\n'],
  ])('%s', (_name, text) => {
    expect(reported(text)).toBe(false);
  });
});

describe('issue 299: what still keeps the 6-gram variety decline', () => {
  const der = (tag: number, content: Buffer): Buffer => {
    const n = content.length;
    const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
    return Buffer.concat([Buffer.from([tag]), len, content]);
  };
  /** The explicit P-256 key with its private scalar replaced by `scalar` (the same length, so the structure still adds up). */
  const withScalar = (scalar: Buffer): string => {
    const b = Buffer.from(ecExplicitBody(1, 'prime256v1', 'sec1'), 'base64');
    // SEQUENCE (4 bytes of header), INTEGER 1 (3 bytes), OCTET STRING header (2 bytes), then the 32-byte scalar.
    scalar.copy(b, 9);
    return b.toString('base64');
  };

  it.each([
    ['an explicit key cut short by four characters', 'EC ', ecExplicitBody(1, 'prime256v1', 'sec1').slice(0, -4)],
    ['an explicit key with four characters added', 'EC ', `${ecExplicitBody(1, 'prime256v1', 'sec1')}AAAA`],
    ['an explicit key under a label that does not match it', 'RSA ', ecExplicitBody(1, 'prime256v1', 'sec1')],
    ['an explicit key whose private scalar is all zero bytes', 'EC ', withScalar(Buffer.alloc(32))],
    ['an explicit key whose private scalar repeats two bytes', 'EC ', withScalar(Buffer.from('ab'.repeat(16) + 'cd'.repeat(16), 'hex'))],
  ])('%s is still declined at width 16', (_name, label, b64) => {
    expect(reported(armor(label, fold(b64, 16)))).toBe(false);
  });

  it('a complete named-curve key whose scalar and public key are filler is still declined', () => {
    // SEC1, named curve P-256, scalar and public point all 0x41: complete, but not explicit.
    const named = Buffer.from(ecP256Body(1), 'base64');
    expect(named.includes(Buffer.from('06072a8648ce3d0101', 'hex'))).toBe(false);
    const filler = der(
      0x30,
      Buffer.concat([Buffer.from('020101', 'hex'), der(0x04, Buffer.alloc(32, 0x41)), der(0xa0, Buffer.from('06082a8648ce3d030107', 'hex')), der(0xa1, der(0x03, Buffer.alloc(66, 0x41)))]),
    ).toString('base64');
    expect(reported(armor('EC ', fold(filler, 16)))).toBe(false);
  });

  it('a random scalar in the test above would be reported (the filler is what declines it)', () => {
    expect(reported(armor('EC ', fold(withScalar(testBytes(32, 'issue-299-scalar')), 16)))).toBe(true);
  });
});
