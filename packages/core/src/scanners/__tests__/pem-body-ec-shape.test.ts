import { createECDH } from 'crypto';
import * as structure from '../../utils/pem-structure';
import { SecretScanner } from '../secret-scanner';
import { derTlv, ecExplicitBody, testBytes } from './pem-test-bodies';

/**
 * Issue 313, items 2 to 5 of issue 304: what `isExplicitEcKey` accepts. It waives
 * the 6-gram variety and mixed-line declines of the second PEM path for an EC key
 * written with explicit curve parameters, and for nothing else. Every body here
 * is built from the SHA-256 chain in `pem-test-bodies.ts`; none is a real key.
 */

const scanner = new SecretScanner({});
const reported = (text: string): boolean => scanner.scanContent(text, { filePath: '/r/x.txt' }).some(m => m.type === 'ssh-private-key');
const fold = (s: string, n: number): string[] => s.match(new RegExp(`.{1,${n}}`, 'g')) ?? [];
const armor = (label: string, lines: string[]): string => [`-----BEGIN ${label}PRIVATE KEY-----`, ...lines, `-----END ${label}PRIVATE KEY-----`].join('\n') + '\n';

const hex = (s: string): Buffer => Buffer.from(s, 'hex');
const seq = (...parts: Buffer[]): Buffer => derTlv(0x30, Buffer.concat(parts));
const int = (content: string): Buffer => derTlv(0x02, hex(content));
const octets = (content: Buffer): Buffer => derTlv(0x04, content);

const PRIME_FIELD = hex('06072a8648ce3d0101');
const ID_EC_PUBLIC_KEY = hex('06072a8648ce3d0201');
/** 64 bytes of one value in the place of the field's prime. */
const PRIME = '7b'.repeat(64);
/** A curve whose coefficients are one repeated byte: the repeats are what fails the 6-gram test. */
const CURVE = seq(octets(Buffer.alloc(32, 0xab)), octets(Buffer.alloc(32, 0xab)));

interface Params {
  version?: Buffer;
  field?: Buffer;
  curve?: Buffer;
  base?: Buffer;
  order?: Buffer;
  cofactor?: Buffer;
}
/** An `ECParameters` SEQUENCE, with any element replaced. */
const ecParameters = (p: Params = {}): Buffer =>
  seq(
    p.version ?? int('01'),
    p.field ?? seq(PRIME_FIELD, int(PRIME)),
    p.curve ?? CURVE,
    p.base ?? octets(Buffer.concat([hex('04'), Buffer.alloc(64, 0xcd)])),
    p.order ?? int(`00${'ef'.repeat(32)}`),
    p.cofactor ?? int('01'),
  );

const SCALAR = testBytes(32, 'issue-313-scalar');
/** A SEC1 key: version 1, the scalar, `[0]` holding `params`, and a `[1]` public key of one repeated byte. */
const sec1 = (params: Buffer, scalar: Buffer = SCALAR): string =>
  seq(int('01'), octets(scalar), derTlv(0xa0, params), derTlv(0xa1, derTlv(0x03, Buffer.concat([hex('0004'), Buffer.alloc(64, 0x99)])))).toString('base64');
/** A PKCS8 key with explicit parameters around `inner`. */
const pkcs8 = (inner: Buffer): string => seq(int('00'), seq(ID_EC_PUBLIC_KEY, ecParameters()), octets(inner)).toString('base64');

/**
 * Folds `b64` at each width from 8 to 39, the widths the second path alone decides,
 * and returns the widths where the result is not what was expected: the key
 * reported or not, and `isExplicitEcKey` reached and giving that same answer (a body
 * that was decided before the check would pin nothing).
 */
function surprises(label: string, b64: string, expected: boolean): string[] {
  const spy = jest.spyOn(structure, 'isExplicitEcKey');
  try {
    const out: string[] = [];
    for (let w = 8; w <= 39; w++) {
      spy.mockClear();
      const got = reported(armor(label, fold(b64, w)));
      const verdicts = spy.mock.results.map(r => r.value as boolean);
      if (got !== expected) out.push(`${w}: reported is ${got}`);
      if (verdicts.length === 0) out.push(`${w}: the check was not reached`);
      else if (verdicts.includes(true) !== expected) out.push(`${w}: the check said ${verdicts.join()}`);
    }
    return out;
  } finally {
    spy.mockRestore();
  }
}
const expectDeclined = (label: string, b64: string): void => expect(surprises(label, b64, false)).toEqual([]);
const expectReported = (label: string, b64: string): void => expect(surprises(label, b64, true)).toEqual([]);

describe('issue 313: the 6-gram waiver is for explicit curve parameters only', () => {
  it('the SEC1 and PKCS8 bodies the cases below change one thing in are reported', () => {
    expectReported('EC ', sec1(ecParameters()));
    expectReported('', pkcs8(seq(int('01'), octets(SCALAR))));
  });

  it('a named-curve SEC1 key with a varied scalar keeps the 6-gram decline', () => {
    expectDeclined('EC ', sec1(hex('06082a8648ce3d030107')));
  });

  it('a SEC1 key with no parameters and a varied scalar keeps the 6-gram decline', () => {
    const b64 = seq(int('01'), octets(SCALAR), derTlv(0xa1, derTlv(0x03, Buffer.alloc(98, 0x99)))).toString('base64');
    expectDeclined('EC ', b64);
  });

  it.each([
    ['a SEQUENCE that holds only the curve name', seq(hex('06082a8648ce3d030107'))],
    ['a SEQUENCE of filler octets', seq(octets(Buffer.alloc(80, 0xab)))],
    ['a version of 4', ecParameters({ version: int('04') })],
    ['a field that does not open with an OBJECT IDENTIFIER', ecParameters({ field: seq(int('01'), int(PRIME)) })],
    ['a field that is not a SEQUENCE', ecParameters({ field: PRIME_FIELD })],
    ['a curve that is not a SEQUENCE', ecParameters({ curve: octets(Buffer.alloc(64, 0xab)) })],
    ['a base point that is not an OCTET STRING', ecParameters({ base: int('01') })],
    ['an empty base point', ecParameters({ base: octets(Buffer.alloc(0)) })],
    ['an order that is not an INTEGER', ecParameters({ order: octets(Buffer.alloc(32, 0xef)) })],
    ['a cofactor that is not an INTEGER', ecParameters({ cofactor: octets(hex('01')) })],
    ['an element after the cofactor', seq(int('01'), seq(PRIME_FIELD, int(PRIME)), CURVE, octets(Buffer.alloc(65, 0xcd)), int('ef'.repeat(32)), int('01'), int('01'))],
    ['a second element beside the parameters', Buffer.concat([ecParameters(), int('01')])],
  ])('a SEC1 key whose [0] holds %s keeps the 6-gram decline', (_name, params) => {
    expectDeclined('EC ', sec1(params));
  });

  it('a PKCS8 key whose algorithm parameter is a SEQUENCE but not ECParameters keeps the 6-gram decline', () => {
    const b64 = seq(int('00'), seq(ID_EC_PUBLIC_KEY, seq(octets(Buffer.alloc(80, 0xab)))), octets(seq(int('01'), octets(SCALAR)))).toString('base64');
    expectDeclined('', b64);
  });

  it.each([
    ['is an OCTET STRING, not a SEQUENCE', octets(Buffer.concat([hex('020101'), octets(SCALAR)]))],
    ['holds only a version', seq(int('01'))],
    ['has version 0', seq(int('00'), octets(SCALAR))],
    ['has an INTEGER where the scalar goes', seq(int('01'), derTlv(0x02, SCALAR))],
    ['has an element that SEC1 does not allow', seq(int('01'), octets(SCALAR), octets(SCALAR))],
  ])('a PKCS8 key with explicit parameters whose inner key %s keeps the 6-gram decline', (_name, inner) => {
    expectDeclined('', pkcs8(inner));
  });

  it('a scalar of 16 bytes is long enough, one of 15 or of 1 is not', () => {
    const scalar = Buffer.from(Array.from({ length: 16 }, (_, i) => (i * 37 + 11) & 0xff));
    expectReported('EC ', sec1(ecParameters(), scalar));
    expectDeclined('EC ', sec1(ecParameters(), scalar.subarray(0, 15)));
    expectDeclined('EC ', sec1(ecParameters(), scalar.subarray(0, 1)));
    expectReported('', pkcs8(seq(int('01'), octets(scalar))));
    expectDeclined('', pkcs8(seq(int('01'), octets(scalar.subarray(0, 15)))));
  });
});

/**
 * The parameter check reads shape only, by decision: the field OID, the curve, the
 * base point and the order are not compared with any real curve. The 40-column
 * rule reports these bodies at 64 columns whatever they hold, and requiring more
 * here would stop reporting bodies that are reported today.
 */
describe('issue 313: the parameter check reads shape only, so a body of the right shape is reported', () => {
  const halfDistinct = Buffer.concat([SCALAR.subarray(0, 16), SCALAR.subarray(0, 16)]);
  const oneByte: Params = { base: octets(hex('04')), order: int('07') };
  const anyOid = seq(hex('06032a0304'), int(PRIME));
  it.each([
    ['a field OID that is not one of the two X9.62 fields', sec1(ecParameters({ field: anyOid }))],
    ['an empty curve SEQUENCE', sec1(ecParameters({ curve: seq() }))],
    ['a base point and an order of one byte each', sec1(ecParameters(oneByte))],
    ['a scalar with exactly half its bytes distinct', sec1(ecParameters(), halfDistinct)],
    ['all four at once', sec1(ecParameters({ field: anyOid, curve: seq(), ...oneByte }), halfDistinct)],
  ])('%s: reported at 8 to 39 columns and at 64', (_name, b64) => {
    expect(new Set(halfDistinct).size).toBe(16);
    expectReported('EC ', b64);
    expect(reported(armor('EC ', fold(b64, 64)))).toBe(true);
  });

  it('one distinct byte fewer than half is filler, and keeps the decline', () => {
    const b = Buffer.from(halfDistinct);
    b[15] = b[0];
    b[31] = b[0];
    expect(new Set(b).size).toBe(15);
    expectDeclined('EC ', sec1(ecParameters(), b));
  });
});

/**
 * A known limit: the check asks for a private scalar of 16 bytes or more, and the
 * two WTLS curves of 112 and 113 bits have shorter ones (openssl writes 14 bytes
 * for wtls1 and 15 for wtls8). Such a key with explicit parameters is reported at
 * 40 columns and wider and not under 40. This states what happens today; it is
 * not a rule that it must stay so.
 */
describe('issue 313: known limit, an explicit-parameter key on a 112 or 113 bit curve', () => {
  // The published constants of each curve, as `openssl ecparam -param_enc explicit -outform DER` writes them.
  const WTLS: Array<[string, number, string]> = [
    ['wap-wsg-idm-ecid-wtls1', 14, '307a020101301c06072a8648ce3d0102301102017106092a8648ce3d010203020201093022040f000000000000000000000000000001040f000000000000000000000000000001041f0401667979a40ba497e5d5c27078061700f44b4af1ecc2630e08785cebcc15020f00fffffffffffffffdbf91af6dea73020102'],
    ['wap-wsg-idm-ecid-wtls8', 15, '3074020101301a06072a8648ce3d0101020f00fffffffffffffffffffffffffde73020040e0000000000000000000000000000040e0000000000000000000000000003041d0400000000000000000000000000010000000000000000000000000002020f0100000000000001ecea551ad837e9020101'],
  ];
  it.each(WTLS)('%s (a scalar of %i bytes): reported at 40 and 64 columns, not at 8 to 39', (curve, size, paramsHex) => {
    const params = hex(paramsHex);
    expect(params.length).toBe(params[1] + 2);
    const d = testBytes(size, `issue-313-${curve}`);
    d[0] = size === 15 ? 0 : d[0] & 0x7f;
    const ecdh = createECDH(curve);
    ecdh.setPrivateKey(d);
    const key = (scalar: Buffer): string => seq(int('01'), octets(scalar), derTlv(0xa0, params), derTlv(0xa1, derTlv(0x03, Buffer.concat([hex('00'), ecdh.getPublicKey()])))).toString('base64');
    const b64 = key(d);
    expectDeclined('EC ', b64);
    // The length of the scalar alone is what declines it: 16 bytes in the same structure are reported.
    expectReported('EC ', key(SCALAR.subarray(0, 16)));
    for (const w of [40, 64]) expect(reported(armor('EC ', fold(b64, w)))).toBe(true);
  });
});

/**
 * The PEM timing cases in `pem-url-fp-corpus.test.ts` never reach `isExplicitEcKey`:
 * their bodies fail earlier, or pass the 6-gram test. These do, at every header, with
 * the longest bodies the 8192-character region holds. The bound is the one the
 * other 1 MB case uses.
 */
describe('issue 313: 1 MB of bodies that reach the explicit-parameter check is scanned in seconds', () => {
  const WIDTH = 39;
  const longScalar = (fill: Buffer): string => sec1(ecParameters(), fill);
  const fourValues = Buffer.from('abcdef98'.repeat(1350), 'hex');
  const cases: Array<[string, string[]]> = [
    ['a complete key whose 5400-byte scalar is filler', fold(longScalar(fourValues), WIDTH)],
    ['a key with four characters after its end', fold(`${longScalar(fourValues).replace(/=+$/, '')}AAAA`, WIDTH)],
    ['a key whose public key is 5400 bytes and whose scalar is 15', fold(seq(int('01'), octets(SCALAR.subarray(0, 15)), derTlv(0xa0, ecParameters()), derTlv(0xa1, derTlv(0x03, fourValues))).toString('base64'), WIDTH)],
    ['a "=" in the middle, so the decode stops there', ((): string[] => {
      const lines = fold(longScalar(fourValues), WIDTH);
      lines[100] = `${lines[100].slice(0, WIDTH - 1)}=`;
      return lines;
    })()],
    ['quoted lines that open with "//" and a last line of "+", so that all three readings run', [...fold(longScalar(fourValues), WIDTH).slice(0, 170).map((l, i) => (i > 10 && i % 2 === 0 ? `"//${l.slice(2)}",` : `"${l}",`)), '+']],
  ];
  const text = (lines: string[]): { text: string; headers: number } => {
    const one = armor('EC ', lines);
    const headers = Math.ceil(1_000_000 / one.length);
    return { text: one.repeat(headers), headers };
  };

  it.each(cases)('%s: the check reads the whole body at every header', (_name, lines) => {
    const input = text(lines);
    expect(input.text.length).toBeGreaterThan(999_999);
    const spy = jest.spyOn(structure, 'isExplicitEcKey');
    try {
      expect(reported(input.text)).toBe(false);
      expect(spy.mock.calls.length).toBeGreaterThanOrEqual(input.headers);
      expect(Math.min(...spy.mock.calls.map(([, b64]) => b64.length))).toBeGreaterThan(5000);
    } finally {
      spy.mockRestore();
    }
  });

  // All five under the one bound: a decode made quadratic on purpose took about 4 s
  // on one of them, which a bound of 8 s on each would let through, and 19 s here.
  it('the five of them together take seconds', () => {
    const inputs = cases.map(([, lines]) => text(lines).text);
    const t0 = Date.now();
    for (const t of inputs) reported(t);
    expect(Date.now() - t0).toBeLessThan(8000);
  }, 60_000);

  it('the explicit key the cases imitate is reported', () => {
    expect(reported(armor('EC ', fold(ecExplicitBody(1, 'prime256v1', 'sec1'), WIDTH)))).toBe(true);
  });
});
