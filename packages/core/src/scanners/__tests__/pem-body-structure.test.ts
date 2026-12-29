import { createPrivateKey } from 'crypto';
import { SecretScanner } from '../secret-scanner';
import { isPemHeaderWithoutBody } from '../../utils/placeholder';
import { ecP256Body, ecP521Body, ed25519Body, ed448Body, randomBody, rsaBody, testBytes } from './pem-test-bodies';

/**
 * Issue 293. The second path (keys folded narrower than 40 columns) declines a
 * body whose base64 holds a placeholder marker such as `fake` or `sample`, and
 * a random key body holds one by chance (about 1 in 33,000 Ed25519 bodies). A
 * body that decodes to a complete, consistent private-key structure for its PEM
 * label is now reported whatever letters its base64 happens to hold; a body
 * that is not one keeps the old verdict.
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

/** The six shapes that only the second path judges (each line under 40 columns). */
function narrowShapes(b64: string, label = ''): Array<[string, string]> {
  return [
    ...[8, 12, 16, 32].map((w): [string, string] => [`width ${w}`, armor(label, fold(b64, w))]),
    ['width 16 without a footer', armor(label, fold(b64, 16), false)],
    ['an uneven fold', armor(label, unevenFold(b64))],
  ];
}

/** `b64` with `text` written over it at `at` (from the end when negative): the length, and so the outer structure, is unchanged. */
const overwrite = (b64: string, at: number, text: string): string => {
  const i = at < 0 ? b64.length + at : at;
  return b64.slice(0, i) + text + b64.slice(i + text.length);
};

// The two Ed25519 PKCS8 bodies reported on the issue (throwaway test keys), and
// seeds of `ed25519Body` whose base64 holds each case of the marker, found by a
// deterministic search over the seeds 0, 1, 2 ...
const ISSUE_BODIES = [
  'MC4CAQAwBQYDK2VwBCIEIMbx28VmfAkeRvAioLZclUhNp0t9Pf4L33oWw7ONuCHe',
  'MC4CAQAwBQYDK2VwBCIEIG4KofGuPyBg8+DFAKE6X0R2cZ/0OXGmc3X7Xdczo2/L',
];
const MARKER_SEEDS: Array<[string, number, RegExp]> = [
  ['FAKE', 95975, /FAKE/],
  ['fAkE', 113756, /fAkE/],
  ['Fake', 368037, /Fake/],
  ['fake', 1088990, /fake/],
];

describe('issue 293: a complete key whose base64 holds a marker by chance is reported', () => {
  const cases: Array<[string, string]> = [];
  ISSUE_BODIES.forEach((b, i) => narrowShapes(b).forEach(([shape, text]) => cases.push([`issue body ${i + 1}, ${shape}`, text])));
  MARKER_SEEDS.forEach(([name, seed]) => narrowShapes(ed25519Body(seed)).forEach(([shape, text]) => cases.push([`seed with ${name}, ${shape}`, text])));

  it('the bodies hold the markers and are real Ed25519 keys', () => {
    for (const b of ISSUE_BODIES) expect(b).toMatch(/fake/i);
    for (const [, seed, marker] of MARKER_SEEDS) {
      const b = ed25519Body(seed);
      expect(b).toMatch(marker);
      expect(createPrivateKey({ key: Buffer.from(b, 'base64'), format: 'der', type: 'pkcs8' }).asymmetricKeyType).toBe('ed25519');
    }
  });

  it.each(cases)('%s', (_name, text) => {
    expect(reported(text)).toBe(true);
  });
});

describe('a real key overwritten with a marker in place is reported (the accepted cost)', () => {
  // Writing over characters keeps the length, so the outer structure still adds
  // up: a real key someone edited for documentation is reported, as it leaks the
  // rest of the key.
  const ed = overwrite(ed25519Body(1), 40, 'FAKE');
  const rsa = overwrite(rsaBody(1), 100, 'FAKE');
  const rsaExample = overwrite(rsaBody(1), 100, 'EXAMPLEKEY');
  // No seed below 30,000,000 gives an Ed25519 body that holds `sample` (about 1 in
  // 18 million do), so that marker is written in.
  const edSample = overwrite(ed25519Body(1), 40, 'Sample');
  it.each([
    ['Ed25519, FAKE over the seed bytes', ed],
    ['Ed25519, Sample over the seed bytes', edSample],
    ['RSA 2048, FAKE inside the modulus', rsa],
    ['RSA 2048, EXAMPLEKEY inside the modulus', rsaExample],
  ])('%s', (_name, b64) => {
    for (const [, text] of narrowShapes(b64)) expect(reported(text)).toBe(true);
  });
});

describe('a body that is not a complete structure keeps the marker decline', () => {
  const rsa = overwrite(rsaBody(1), 100, 'FAKE');
  it.each([
    ['random base64 with FAKE in it', `${randomBody(40, 3)}FAKE${randomBody(40, 4)}`],
    ['a truncated RSA key with FAKE (the first 640 characters)', rsa.slice(0, 640)],
    ['an RSA key with FAKE and one character removed', rsa.slice(0, 600) + rsa.slice(601)],
    ['an RSA key with FAKE and four characters added', `${rsa}AAAA`],
    ['an Ed25519 key with FAKE written over its length byte', overwrite(ed25519Body(1), 0, 'FAKE')],
    ['the realistic first line of an RSA key over random base64 with FAKE', `MIIEvQIBADANBgkqhkiG9w0BAQEFAASC${randomBody(60, 5)}FAKE${randomBody(1527, 6)}=`],
  ])('%s', (_name, b64) => {
    for (const [, text] of narrowShapes(b64)) expect(reported(text)).toBe(false);
  });

  it('a key cut by an omission line is judged in pieces, which are not complete', () => {
    // A marker in each piece: the head of the first, the tail of the second.
    const lines = fold(overwrite(rsa, -60, 'FAKE'), 32);
    lines.splice(10, 0, '...');
    expect(reported(armor('', lines))).toBe(false);
  });

  it('a structure that does not match its label is not complete', () => {
    const ed = overwrite(ed25519Body(1), 40, 'FAKE');
    for (const label of ['RSA ', 'EC ', 'DSA ', 'ENCRYPTED ', 'OPENSSH ', 'PGP ']) {
      expect(reported(armor(label, fold(ed, 16)))).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------
// The structural rule for each label, on fixed keys with a marker written in.
// ---------------------------------------------------------------------------

const der = (tag: number, content: Buffer): Buffer => {
  const n = content.length;
  const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, content]);
};
const int = (b: Buffer): Buffer => der(0x02, b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b);

/** An OpenSSL DSA private key: a SEQUENCE of six INTEGERs, version 0 first (fixed numbers; only the shape is judged). */
function dsaBody(seed: number): string {
  const ints = [Buffer.from([0]), testBytes(128, `dsa-p-${seed}`), testBytes(20, `dsa-q-${seed}`), testBytes(128, `dsa-g-${seed}`), testBytes(128, `dsa-y-${seed}`), testBytes(20, `dsa-x-${seed}`)];
  return der(0x30, Buffer.concat(ints.map(int))).toString('base64');
}

/** An OpenSSH key blob (openssh-key-v1), unencrypted or with a cipher whose private section is opaque. */
function opensshBody(seed: number, cipher: 'none' | 'aes256-ctr' | 'aes256-gcm@openssh.com'): string {
  const str = (b: Buffer): Buffer => {
    const l = Buffer.alloc(4);
    l.writeUInt32BE(b.length);
    return Buffer.concat([l, b]);
  };
  const pub = testBytes(32, `openssh-pub-${seed}`);
  const pubBlob = str(Buffer.concat([str(Buffer.from('ssh-ed25519')), str(pub)]));
  let priv: Buffer;
  if (cipher === 'none') {
    const check = testBytes(4, `openssh-check-${seed}`);
    const inner = Buffer.concat([check, check, str(Buffer.from('ssh-ed25519')), str(pub), str(Buffer.concat([testBytes(32, `openssh-sec-${seed}`), pub])), str(Buffer.from('user@host'))]);
    const pad = Buffer.from(Array.from({ length: (8 - (inner.length % 8)) % 8 }, (_, i) => i + 1));
    priv = Buffer.concat([inner, pad]);
  } else {
    priv = testBytes(160, `openssh-enc-${seed}`);
  }
  const kdf = cipher === 'none' ? str(Buffer.alloc(0)) : str(Buffer.concat([str(testBytes(16, `openssh-salt-${seed}`)), Buffer.from([0, 0, 0, 16])]));
  const tag = cipher === 'aes256-gcm@openssh.com' ? testBytes(16, `openssh-tag-${seed}`) : Buffer.alloc(0);
  return Buffer.concat([
    Buffer.from('openssh-key-v1\0'),
    str(Buffer.from(cipher)),
    str(Buffer.from(cipher === 'none' ? 'none' : 'bcrypt')),
    kdf,
    Buffer.from([0, 0, 0, 1]),
    pubBlob,
    str(priv),
    tag,
  ]).toString('base64');
}

const rsaKey = createPrivateKey({ key: Buffer.from(rsaBody(2), 'base64'), format: 'der', type: 'pkcs8' });
const ecKey = createPrivateKey({ key: Buffer.from(ecP256Body(2), 'base64'), format: 'der', type: 'pkcs8' });

/** A label, a body made fixed from a seed, and a place in its key material for the marker (the marker check reads the first and last 128 characters). */
const LABELLED: Array<[string, string, string, number]> = [
  ['PKCS8 Ed25519', '', ed25519Body(2), 40],
  ['PKCS8 EC P-256', '', ecP256Body(2), 60],
  ['PKCS8 RSA 2048', '', rsaBody(2), 100],
  ['PKCS1 RSA 2048', 'RSA ', rsaKey.export({ type: 'pkcs1', format: 'der' }).toString('base64'), 100],
  ['SEC1 EC P-256', 'EC ', ecKey.export({ type: 'sec1', format: 'der' }).toString('base64'), 20],
  ['DSA', 'DSA ', dsaBody(2), 100],
  // The encrypted body changes on every run (a random salt and IV), but only its ciphertext does.
  ['ENCRYPTED PKCS8', 'ENCRYPTED ', rsaKey.export({ type: 'pkcs8', format: 'der', cipher: 'aes-256-cbc', passphrase: 'pw' }).toString('base64'), -60],
  ['OpenSSH, unencrypted', 'OPENSSH ', opensshBody(2, 'none'), 100],
  ['OpenSSH, aes256-ctr', 'OPENSSH ', opensshBody(2, 'aes256-ctr'), -60],
  ['OpenSSH, aes256-gcm with its tag after the blob', 'OPENSSH ', opensshBody(2, 'aes256-gcm@openssh.com'), -60],
];

describe('the structure each label must decode to', () => {
  it.each(LABELLED)('%s with a marker is reported at narrow widths', (_name, label, b64, at) => {
    const marked = overwrite(b64, at, 'FAKE');
    for (const [, text] of narrowShapes(marked, label)) expect(reported(text)).toBe(true);
  });

  it.each(LABELLED)('%s with a marker and a byte too many or too few is declined', (_name, label, b64, at) => {
    const marked = overwrite(b64, at, 'FAKE');
    for (const broken of [`${marked}AAAA`, marked.slice(0, -4)]) {
      expect(reported(armor(label, fold(broken, 16)))).toBe(false);
    }
  });

  it('the bodies are what their labels say', () => {
    expect(createPrivateKey({ key: Buffer.from(LABELLED[3][2], 'base64'), format: 'der', type: 'pkcs1' }).asymmetricKeyType).toBe('rsa');
    expect(createPrivateKey({ key: Buffer.from(LABELLED[4][2], 'base64'), format: 'der', type: 'sec1' }).asymmetricKeyType).toBe('ec');
  });

  it('an unencrypted OpenSSH key whose two check numbers differ is declined', () => {
    const b = Buffer.from(opensshBody(2, 'none'), 'base64');
    // The check numbers follow the private section's length; flip a byte of the second.
    const at = b.lastIndexOf(Buffer.from('ssh-ed25519')) - 4 - 1;
    b[at] ^= 0xff;
    const marked = overwrite(b.toString('base64'), 100, 'FAKE');
    expect(reported(armor('OPENSSH ', fold(marked, 16)))).toBe(false);
  });

  it('an unreadable header label keeps the decline', () => {
    const marked = overwrite(ed25519Body(2), 40, 'FAKE');
    const text = `${fold(marked, 16).join('\n')}\n`;
    expect(isPemHeaderWithoutBody(`xx\n${text}`, 2)).toBe(true);
  });
});

describe('a body whose padding is folded onto a line of its own', () => {
  // A body ending in `==` folded so that its last line is a lone `=`: that line is
  // padding, not part of the joined body, which is then one short of a multiple of 4.
  const ed448 = overwrite(ed448Body(1), 30, 'FAKE');
  const p521 = overwrite(ecP521Body(1), 60, 'FAKE');
  const sec1 = overwrite(ecP521Body(1, 'sec1'), 20, 'FAKE');
  it('the bodies end in "==" and are the keys they say', () => {
    expect(ed448).toHaveLength(100);
    for (const b of [ed448, p521, sec1]) expect(b.endsWith('==')).toBe(true);
    expect(createPrivateKey({ key: Buffer.from(ed448Body(1), 'base64'), format: 'der', type: 'pkcs8' }).asymmetricKeyType).toBe('ed448');
    expect(createPrivateKey({ key: Buffer.from(ecP521Body(1), 'base64'), format: 'der', type: 'pkcs8' }).asymmetricKeyType).toBe('ec');
    expect(createPrivateKey({ key: Buffer.from(ecP521Body(1, 'sec1'), 'base64'), format: 'der', type: 'sec1' }).asymmetricKeyType).toBe('ec');
  });
  it.each([
    ['Ed448 PKCS8 at width 33', '', ed448, 33],
    ['EC P-521 PKCS8 at width 17', '', p521, 17],
    ['EC P-521 PKCS8 at width 19', '', p521, 19],
    ['EC P-521 SEC1 at width 13', 'EC ', sec1, 13],
    ['EC P-521 SEC1 at width 23', 'EC ', sec1, 23],
  ])('%s, with FAKE written in, is reported', (_name, label, b64, w) => {
    const lines = fold(b64, w);
    expect(lines[lines.length - 1]).toBe('=');
    expect(reported(armor(label, lines))).toBe(true);
  });
  it('a body with a stray "=" in the middle is still not a structure', () => {
    const b = `${ed448.slice(0, 48)}=${ed448.slice(49)}`;
    expect(reported(armor('', fold(b, 33)))).toBe(false);
  });
});
