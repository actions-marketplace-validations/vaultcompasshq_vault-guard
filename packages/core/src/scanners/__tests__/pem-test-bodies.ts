import { checkPrimeSync, createECDH, createHash, createPrivateKey } from 'crypto';

/**
 * A deterministic body of base64 characters that behaves like key material: a
 * chain of SHA-256 digests, so it has no repeated phrase and no word-like runs
 * beyond what random bytes give. (The linear-congruential bodies these tests used
 * before repeat every few hundred characters, which a real key never does.)
 */
export function randomBody(n: number, seed = 1): string {
  let out = '';
  let h = createHash('sha256').update(`vault-guard-test-body-${seed}`).digest();
  while (out.length < n) {
    out += h.toString('base64').replace(/=/g, '');
    h = createHash('sha256').update(h).digest();
  }
  return out.slice(0, n);
}

/** `n` deterministic bytes: the SHA-256 chain that `randomBody` uses, under its own label. */
export function testBytes(n: number, label: string): Buffer {
  const parts: Buffer[] = [];
  let h = createHash('sha256').update(`vault-guard-test-key-${label}`).digest();
  let have = 0;
  while (have < n) {
    parts.push(h);
    have += h.length;
    h = createHash('sha256').update(h).digest();
  }
  return Buffer.concat(parts).subarray(0, n);
}

/** The 16 bytes every Ed25519 PKCS8 key opens with (RFC 8410): the 32-byte seed follows. */
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/**
 * The base64 body of a fixed Ed25519 PKCS8 key. Every 32 bytes are a valid
 * Ed25519 private key, so this is a real key, made from its seed the same way
 * on every run.
 */
export function ed25519Body(seed: number): string {
  return Buffer.concat([ED25519_PKCS8_PREFIX, testBytes(32, `ed25519-${seed}`)]).toString('base64');
}

/** The base64 body of a fixed EC P-256 PKCS8 key, with its public key, as Node writes one. */
export function ecP256Body(seed: number): string {
  const d = testBytes(32, `ec-p256-${seed}`);
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(d);
  const pub = ecdh.getPublicKey();
  const jwk = {
    kty: 'EC',
    crv: 'P-256',
    d: d.toString('base64url'),
    x: pub.subarray(1, 33).toString('base64url'),
    y: pub.subarray(33, 65).toString('base64url'),
  };
  return createPrivateKey({ key: jwk, format: 'jwk' }).export({ type: 'pkcs8', format: 'der' }).toString('base64');
}

const toBig = (b: Buffer): bigint => BigInt(`0x${b.toString('hex')}`);
const fromBig = (x: bigint): Buffer => {
  const hex = x.toString(16);
  return Buffer.from(hex.length % 2 === 0 ? hex : `0${hex}`, 'hex');
};

/** The first prime at or above an odd number made from the chain, with its top two bits set. */
function testPrime(bits: number, label: string, e: bigint): bigint {
  const b = testBytes(bits / 8, label);
  b[0] |= 0xc0;
  b[b.length - 1] |= 1;
  let p = toBig(b);
  while (!checkPrimeSync(p) || (p - 1n) % e === 0n) p += 2n;
  return p;
}

function modInverse(a: bigint, m: bigint): bigint {
  let [r0, r1] = [a % m, m];
  let [s0, s1] = [1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return ((s0 % m) + m) % m;
}

/**
 * The base64 body of a fixed RSA PKCS8 key: two primes found from the chain, so
 * the key is a working RSA key and is the same on every run.
 */
export function rsaBody(seed: number, bits = 2048): string {
  const e = 65537n;
  const p = testPrime(bits / 2, `rsa-${bits}-${seed}-p`, e);
  const q = testPrime(bits / 2, `rsa-${bits}-${seed}-q`, e);
  const d = modInverse(e, (p - 1n) * (q - 1n));
  const u = (x: bigint): string => fromBig(x).toString('base64url');
  const jwk = { kty: 'RSA', n: u(p * q), e: u(e), d: u(d), p: u(p), q: u(q), dp: u(d % (p - 1n)), dq: u(d % (q - 1n)), qi: u(modInverse(q, p)) };
  return createPrivateKey({ key: jwk, format: 'jwk' }).export({ type: 'pkcs8', format: 'der' }).toString('base64');
}

/** The 16 bytes every Ed448 PKCS8 key opens with (RFC 8410): the 57-byte seed follows. */
const ED448_PKCS8_PREFIX = Buffer.from('3047020100300506032b6571043b0439', 'hex');

/** The base64 body of a fixed Ed448 PKCS8 key: 100 characters, ending in `==`. */
export function ed448Body(seed: number): string {
  return Buffer.concat([ED448_PKCS8_PREFIX, testBytes(57, `ed448-${seed}`)]).toString('base64');
}

/** The base64 body of a fixed EC P-521 key, as PKCS8 or SEC1, with its public key, as Node writes one. */
export function ecP521Body(seed: number, type: 'pkcs8' | 'sec1' = 'pkcs8'): string {
  const d = testBytes(66, `ec-p521-${seed}`);
  d[0] &= 0x01;
  const ecdh = createECDH('secp521r1');
  ecdh.setPrivateKey(d);
  const pub = ecdh.getPublicKey();
  const jwk = {
    kty: 'EC',
    crv: 'P-521',
    d: d.toString('base64url'),
    x: pub.subarray(1, 67).toString('base64url'),
    y: pub.subarray(67, 133).toString('base64url'),
  };
  return createPrivateKey({ key: jwk, format: 'jwk' }).export({ type, format: 'der' }).toString('base64');
}

/**
 * Public curve parameters as `openssl ecparam -name <curve> -param_enc explicit
 * -outform DER` writes them (an X9.62 `ECParameters` SEQUENCE: version, prime
 * field, curve coefficients and seed, base point, order, cofactor). They are the
 * published constants of each curve, not key material.
 */
const EXPLICIT_EC_PARAMS = {
  prime256v1:
    '3081f7020101302c06072a8648ce3d0101022100ffffffff00000001000000000000000000000000ffffffffffffffffffffffff305b0420ffffffff00000001000000000000000000000000fffffffffffffffffffffffc04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b031500c49d360886e704936a6678e1139d26b7819f7e900441046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551020101',
  secp256k1:
    '3081e0020101302c06072a8648ce3d0101022100fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f3044042000000000000000000000000000000000000000000000000000000000000000000420000000000000000000000000000000000000000000000000000000000000000704410479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141020101',
  secp384r1:
    '30820157020101303c06072a8648ce3d0101023100fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff307b0430fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc0430b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef031500a335926aa319a27a1d00896a6773a4827acdac73046104aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f023100ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973020101',
  secp521r1:
    '308201c3020101304d06072a8648ce3d0101024201ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff30819f044201fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc04420051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00031500d09e8800291cb85396cc6717393284aaa0da64ba0481850400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650024201fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409020101',
} as const;

export type ExplicitCurve = keyof typeof EXPLICIT_EC_PARAMS;

/** One DER element with a definite length of up to two length bytes. */
export const derTlv = (tag: number, content: Buffer): Buffer => {
  const n = content.length;
  const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, content]);
};

/** The DER OBJECT IDENTIFIER 1.2.840.10045.2.1, id-ecPublicKey. */
const ID_EC_PUBLIC_KEY = Buffer.from('06072a8648ce3d0201', 'hex');

/**
 * The base64 body of a fixed EC private key written with explicit curve
 * parameters (issue 299), as SEC1 (`EC PRIVATE KEY`) or PKCS8 (`PRIVATE KEY`),
 * byte for byte what `openssl ecparam -name <curve> -genkey -param_enc explicit`
 * writes for the same private scalar (and `openssl pkcs8 -topk8 -nocrypt` for
 * PKCS8). The scalar comes from the chain, so the key is the same on every run.
 */
export function ecExplicitBody(seed: number, curve: ExplicitCurve, type: 'sec1' | 'pkcs8' = 'sec1'): string {
  const size = curve === 'secp521r1' ? 66 : curve === 'secp384r1' ? 48 : 32;
  const d = testBytes(size, `ec-explicit-${curve}-${seed}`);
  if (curve === 'secp521r1') d[0] &= 0x01;
  const ecdh = createECDH(curve);
  ecdh.setPrivateKey(d);
  const pub = derTlv(0xa1, derTlv(0x03, Buffer.concat([Buffer.from([0]), ecdh.getPublicKey()])));
  const params = Buffer.from(EXPLICIT_EC_PARAMS[curve], 'hex');
  const version1 = Buffer.from('020101', 'hex');
  if (type === 'sec1') return derTlv(0x30, Buffer.concat([version1, derTlv(0x04, d), derTlv(0xa0, params), pub])).toString('base64');
  const inner = derTlv(0x30, Buffer.concat([version1, derTlv(0x04, d), pub]));
  return derTlv(0x30, Buffer.concat([Buffer.from('020100', 'hex'), derTlv(0x30, Buffer.concat([ID_EC_PUBLIC_KEY, params])), derTlv(0x04, inner)])).toString('base64');
}
