import { createHash, createHmac, randomBytes, scrypt, scryptSync } from 'crypto';
import { inspect } from 'util';

/**
 * How the matched text of a value-bearing rule is turned into keys.
 *
 * Two forms, for two audiences:
 *
 *  - In-process: {@link processValueDigest}, an HMAC-SHA256 under a random key
 *    drawn once per process. It is what `SecretMatch.valueDigest` holds and is
 *    used only to compare and deduplicate matches inside one run. It is never
 *    written out, and since the key never leaves the process it gives a
 *    reader nothing to test a guess against.
 *  - Published: {@link contentFingerprintV3}, a scrypt digest keyed on the
 *    path, the rule and the value, with a fixed, public, versioned salt. It is
 *    what JSON, SARIF and baseline files carry. It must be the same on every
 *    machine, so no secret key can be used; scrypt instead makes each guess
 *    expensive (memory-hard), where the old `vg-fp-v2` form cost one SHA-256.
 *
 * The raw matched text travels with the match in a {@link MatchValue} under
 * the {@link MATCH_VALUE} symbol, so the slow form can be computed lazily,
 * only where a fingerprint is published, once per distinct finding.
 */

/** Tag of the published content fingerprint format. */
export const CONTENT_FINGERPRINT_TAG = 'vg-fp-v3';

/**
 * scrypt cost for the published content fingerprint: N = 2^12, r = 8, p = 1,
 * so 4 MiB of memory per derivation (128 * N * r bytes). An offline guesser
 * pays one such derivation per guess per (path, rule) pair: the salt carries
 * the path and the rule, so a guess list is re-run for each distinct pair,
 * but it carries nothing per repository, so a dictionary precomputed for a
 * common pair is reusable across repositories (see
 * {@link contentFingerprintV3} for why). That is against two SHA-256
 * compressions for the `vg-fp-v2` form: several orders of
 * magnitude per guess, and memory-hard, which blunts GPU and ASIC rigs.
 *
 * Chosen below the classic interactive-login N = 2^14 on purpose: a scan pays
 * one derivation per distinct published finding, and a data file can carry
 * hundreds of distinct tokens. Measured on a loaded 8-core laptop, 2^12 is
 * about 25 to 50 ms per derivation on one core, and a 500-row file of
 * distinct tokens added about 5 s to a JSON scan with four derivations at a
 * time; 2^14 would make that roughly four times longer.
 *
 * Changing any of these values changes every published fingerprint: it needs
 * a new tag, never an edit in place.
 */
export const CONTENT_FINGERPRINT_SCRYPT = Object.freeze({
  N: 1 << 12,
  r: 8,
  p: 1,
  keyLength: 32,
});

/**
 * Tag of the published whole-file digest a header-only baseline entry carries
 * (`file_digest`). Same KDF and cost as the content fingerprint
 * ({@link CONTENT_FINGERPRINT_SCRYPT}), under its own salt label, so a file
 * digest is never a content fingerprint of the same bytes. The form before it
 * was an untagged SHA-256 of the file, hence v2.
 */
export const FILE_DIGEST_TAG = 'vg-fd-v2';

/** Under the symbol, the raw matched text of a value-bearing match. */
export const MATCH_VALUE: unique symbol = Symbol('vault-guard.match-value');

/**
 * Holder for the raw matched text. The text is kept in a private field, so it
 * is absent from `JSON.stringify`, from `util.inspect` (and so from
 * `console.log` of a match) and from object spreads of the holder itself.
 */
export class MatchValue {
  readonly #raw: string;

  constructor(raw: string) {
    this.#raw = raw;
  }

  /** The raw matched text. For key derivation inside this package only. */
  reveal(): string {
    return this.#raw;
  }

  toJSON(): string {
    return '[redacted]';
  }

  [inspect.custom](): string {
    return 'MatchValue [redacted]';
  }
}

let processKey: Buffer | undefined;

/**
 * HMAC-SHA256 of the raw matched text under a 32-byte key drawn from
 * `crypto.randomBytes` the first time it is needed in this process. Equal
 * texts give equal digests within a process and unrelated digests across
 * processes. For in-process comparison only: it must never be written out,
 * and nothing published may be derived from it.
 */
export function processValueDigest(raw: string): string {
  processKey ??= randomBytes(32);
  return createHmac('sha256', processKey).update(raw, 'utf8').digest('hex');
}

/** {@link processValueDigest} over bytes: a memo key for a file's content, never written out. */
function processBytesDigest(bytes: Buffer): string {
  processKey ??= randomBytes(32);
  return createHmac('sha256', processKey).update(bytes).digest('hex');
}

/**
 * The two fields a value-bearing match carries for its raw matched text: the
 * in-process digest and the wrapped value. The scanner's one way of attaching
 * them, so the two cannot disagree.
 */
export function valueFields(raw: string): { valueDigest: string; [MATCH_VALUE]: MatchValue } {
  return { valueDigest: processValueDigest(raw), [MATCH_VALUE]: new MatchValue(raw) };
}

/**
 * Most scrypt derivations one run performs. Past it, a value-bearing finding
 * is still reported and still blocks, but it publishes no content
 * fingerprint: its only published key is the positional one (`fingerprint`,
 * SARIF `vault-guard/v1`), which has no value component, and a run
 * diagnostic says how many findings that was. Nothing fast-hashed is ever
 * published in its place.
 *
 * 10,000 because the cost is set by the content being scanned, and a pull
 * request from a fork chooses that content: a 32 MiB file of distinct tokens
 * holds about 270,000 findings. A repository with more distinct value-bearing
 * findings than 10,000 is a data dump, not a set of secrets anyone baselines
 * one by one.
 *
 * The cap bounds the work, not the wall-clock time, and no time is promised.
 * Two measurements, each on one machine: at 10 to 50 ms per derivation, four
 * at a time, on a loaded 8-core laptop, a full cap comes to roughly half a
 * minute to two minutes; on a CPU-starved machine a full cap of 10,000 took
 * 7 min 45 s of wall time (audit 2026-12-08). A slow shared runner should be
 * expected nearer the second figure.
 *
 * The whole-file digests of header-only baseline entries ({@link fileDigestV2})
 * are counted against the same cap: one derivation per baselined file, see
 * {@link ContentKeyRun.fileDigest}.
 */
export const CONTENT_KEY_DERIVATION_CAP = 10_000;

/** Twice the 128 * N * r * p bytes scrypt needs, so Node's own limit never refuses it. */
const MAXMEM = 2 * 128 * CONTENT_FINGERPRINT_SCRYPT.N * CONTENT_FINGERPRINT_SCRYPT.r * CONTENT_FINGERPRINT_SCRYPT.p;

const saltFor = (relPath: string, rule: string): string => `${CONTENT_FINGERPRINT_TAG}\0${relPath}\0${rule}`;

function deriveSync(relPath: string, rule: string, raw: string): string {
  const { N, r, p, keyLength } = CONTENT_FINGERPRINT_SCRYPT;
  return scryptSync(raw, saltFor(relPath, rule), keyLength, { N, r, p, maxmem: MAXMEM }).toString('hex');
}

function deriveAsync(relPath: string, rule: string, raw: string): Promise<string> {
  const { N, r, p, keyLength } = CONTENT_FINGERPRINT_SCRYPT;
  return new Promise((resolve, reject) =>
    scrypt(raw, saltFor(relPath, rule), keyLength, { N, r, p, maxmem: MAXMEM }, (err, key) =>
      err ? reject(err) : resolve(key.toString('hex')),
    ),
  );
}

const fileSaltFor = (relPath: string): string => `${FILE_DIGEST_TAG}\0${relPath}`;

/**
 * The published whole-file digest (`vg-fd-v2`):
 * `scrypt(file bytes, salt = "vg-fd-v2" NUL relpath)`, 32 bytes, hex, with the
 * cost of {@link CONTENT_FINGERPRINT_SCRYPT}. It is what a header-only
 * baseline entry's `file_digest` holds: the entry matches only while the
 * file's raw bytes are unchanged.
 *
 * Slow for the same reason the content fingerprint is. A rule that matches
 * only a marker (every `extra_patterns` rule) gets no content key, and the
 * file it matched in can be one short line holding a low-entropy secret; a
 * plain SHA-256 of that file, committed in a baseline, lets anyone who can
 * guess the rest of the file test values at hash speed. The salt is fixed
 * and public, with the path in it and no rule: the digest is of the file,
 * shared by every entry in it. One derivation per call, no memo and no cap;
 * a scan and the baseline writer use {@link ContentKeyRun.fileDigest}.
 */
export function fileDigestV2(relPath: string, bytes: Buffer): string {
  const { N, r, p, keyLength } = CONTENT_FINGERPRINT_SCRYPT;
  return scryptSync(bytes, fileSaltFor(relPath), keyLength, { N, r, p, maxmem: MAXMEM }).toString('hex');
}

/**
 * The `file_digest` 1.14.0 and earlier wrote: SHA-256 over the file's raw
 * bytes. Read-side compatibility only, like {@link legacyContentFingerprintV2}:
 * the baseline reader computes it in-process to keep matching an entry an
 * older release wrote, for the same window as `vg-fp-v2`: throughout 1.15.x,
 * dropped no earlier than 1.16.0. Nothing writes it out, and no new output
 * may. Remove it, with its callers, when the `vg-fp-v2` path is removed.
 */
export function legacyFileDigestSha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * The published content fingerprint (`vg-fp-v3`):
 * `scrypt(raw match, salt = "vg-fp-v3" NUL relpath NUL rule)`, 32 bytes, hex.
 * One derivation per call, no memo and no cap: for a caller deriving one key.
 * A scan uses a {@link ContentKeyRun}, which memoizes and bounds the work.
 *
 * The salt is fixed and public by design: CI and a laptop must agree, and a
 * baseline is committed. The path and rule in it mean one derivation answers
 * one (path, rule, guess) only, so a guess list must be re-run per finding
 * shape. It has no repository component, so a dictionary precomputed for a
 * common pair (`.env`, `database-url`, say) is reusable across every
 * repository that has that pair. None was added on purpose: the only stable
 * repository identity is its root commit, which a shallow CI checkout cannot
 * see, so CI and a laptop would derive different keys and committed
 * baselines would stop matching.
 */
export function contentFingerprintV3(relPath: string, rule: string, raw: string): string {
  return deriveSync(relPath, rule, raw);
}

/** One finding's inputs to a content fingerprint. */
export interface ContentKeyInput {
  relPath: string;
  rule: string;
  raw: string;
}

/**
 * The content fingerprints of one run (one CLI scan, one baseline write, one
 * MCP tool call). It owns its memo, so nothing evicts a key the same run
 * still needs, and it bounds the run's scrypt work at `cap` distinct
 * derivations: one per (path, rule, value) content key and one per
 * (path, bytes) whole-file digest, against one shared count. Keys and
 * digests past the cap are refused (undefined), never computed in a faster
 * form. Memo keys are the in-process HMAC of the value or of the file bytes,
 * never the value. Dropped with the run.
 */
export class ContentKeyRun {
  private readonly memo = new Map<string, string>();
  private readonly refused = new Set<string>();
  private readonly refusedFiles = new Set<string>();
  /** File copies holding a place in the cap (see {@link reserveFileDigest}). */
  private readonly reservedFiles = new Set<string>();
  private derived = 0;

  constructor(readonly cap: number = CONTENT_KEY_DERIVATION_CAP) {}

  private static key(relPath: string, rule: string, raw: string): string {
    return `key\0${relPath}\0${rule}\0${processValueDigest(raw)}`;
  }

  /** Distinct findings this run refused a content fingerprint because of the cap. */
  get overCap(): number {
    return this.refused.size;
  }

  /**
   * Distinct files this run refused a whole-file digest because of the cap. A
   * finding the baseline reader suppressed by an entry in the old form at the
   * cap needed no digest, and does not count its file here.
   */
  get overCapFileDigests(): number {
    return this.refusedFiles.size;
  }

  /** True when the cap refused anything in this run, a content key or a file digest. */
  get capExceeded(): boolean {
    return this.refused.size > 0 || this.refusedFiles.size > 0;
  }

  /**
   * Places taken in the cap: distinct derivations performed, claimed by a
   * prime in progress, or reserved without deriving ({@link reserveFileDigest}).
   */
  get derivations(): number {
    return this.derived;
  }

  /** Claim a derivation slot for `k`, or record `k` as refused in `refused`. */
  private claim(k: string, refused: Set<string> = this.refused): boolean {
    if (refused.has(k)) return false;
    if (this.derived >= this.cap) {
      refused.add(k);
      return false;
    }
    this.derived++;
    return true;
  }

  /**
   * The whole-file digest ({@link fileDigestV2}) of one copy of a file, derived
   * on demand within the same cap as the content keys; undefined past it.
   *
   * What bounds it: the baseline reader asks only for a file that a
   * header-only entry of the baseline names at the finding's exact position
   * (and under `--trust-base` the baseline is the base ref's, so a head
   * cannot add to that list), and the writer asks once per tracked file with
   * an accepted header-only finding. Both are one derivation per file copy,
   * not per finding, and both stop at the cap with everything else.
   */
  fileDigest(relPath: string, bytes: Buffer): string | undefined {
    const k = `file\0${relPath}\0${processBytesDigest(bytes)}`;
    const hit = this.memo.get(k);
    if (hit !== undefined) return hit;
    if (!this.reservedFiles.has(k) && !this.claim(k, this.refusedFiles)) return undefined;
    const out = fileDigestV2(relPath, bytes);
    this.memo.set(k, out);
    return out;
  }

  /**
   * @internal For {@link applyBaseline} only; not part of the package API.
   *
   * Take the place in the cap that {@link fileDigest} would take for this copy
   * of a file, without deriving anything. False when the cap leaves no place;
   * that is not recorded as a refusal, since the caller has another way to
   * match. A later {@link fileDigest} for the same copy takes no second place.
   *
   * For the baseline reader's old-form entries: the place is kept so that
   * which other files get a digest, and so which findings are suppressed,
   * does not depend on the form an entry is in.
   */
  reserveFileDigest(relPath: string, bytes: Buffer): boolean {
    const k = `file\0${relPath}\0${processBytesDigest(bytes)}`;
    if (this.memo.has(k) || this.reservedFiles.has(k)) return true;
    if (this.derived >= this.cap) return false;
    this.derived++;
    this.reservedFiles.add(k);
    return true;
  }

  /** The key, derived on demand within the cap; undefined past it. */
  get(relPath: string, rule: string, raw: string): string | undefined {
    const k = ContentKeyRun.key(relPath, rule, raw);
    const hit = this.memo.get(k);
    if (hit !== undefined) return hit;
    if (!this.claim(k)) return undefined;
    const out = deriveSync(relPath, rule, raw);
    this.memo.set(k, out);
    return out;
  }

  /**
   * Derive the keys of `items` ahead of the synchronous readers, `concurrency`
   * at a time on libuv's thread pool. Slots are claimed in input order, so
   * which findings fall past the cap is the same on every run over the same
   * results. An optimisation: a reader that finds a key missing derives it.
   */
  async prime(items: Iterable<ContentKeyInput>, concurrency = 4): Promise<void> {
    const todo: Array<[string, ContentKeyInput]> = [];
    const queued = new Set<string>();
    for (const it of items) {
      const k = ContentKeyRun.key(it.relPath, it.rule, it.raw);
      if (this.memo.has(k) || queued.has(k)) continue;
      if (!this.claim(k)) continue;
      queued.add(k);
      todo.push([k, it]);
    }
    let next = 0;
    const worker = async (): Promise<void> => {
      while (next < todo.length) {
        const [k, { relPath, rule, raw }] = todo[next++];
        this.memo.set(k, await deriveAsync(relPath, rule, raw));
      }
    };
    await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, todo.length)) }, worker));
  }
}

/**
 * The 1.x content fingerprint, `sha256("vg-fp-v2" NUL relpath NUL rule NUL
 * sha256(raw match))`. Read-side compatibility only: the baseline reader
 * computes it in-process to keep matching an entry an older release wrote,
 * throughout 1.15.x. Nothing writes it out, and no new output may: it is
 * the form that lets a low-entropy value be guessed at hash speed.
 * Remove it, with its callers, no earlier than 1.16.0.
 */
export function legacyContentFingerprintV2(relPath: string, rule: string, raw: string): string {
  const valueSha = createHash('sha256').update(raw, 'utf8').digest('hex');
  return createHash('sha256').update(`vg-fp-v2\0${relPath}\0${rule}\0${valueSha}`, 'utf8').digest('hex');
}
