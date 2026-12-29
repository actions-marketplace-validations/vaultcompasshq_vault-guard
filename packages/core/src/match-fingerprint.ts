import fs from 'fs';
import path from 'path';
import { createHash } from 'crypto';
import type { SecretMatch } from './types';
import { climbsOut } from './utils/dot-dot';
import { MATCH_VALUE, ContentKeyRun, contentFingerprintV3, legacyContentFingerprintV2, type ContentKeyInput } from './value-digest';

function relativeFingerprintKey(file: string, cwd: string | null): string {
  if (cwd === null) return file.split(path.sep).join('/');
  if (!path.isAbsolute(file)) return file.split(path.sep).join('/');
  const rel = path.relative(cwd, file);
  if (climbsOut(rel) || path.isAbsolute(rel)) return file.split(path.sep).join('/');
  return (rel || '.').split(path.sep).join('/');
}

/**
 * Stable fingerprint for a match location + rule id (no raw secret material).
 * Same inputs always yield the same hex digest (SHA-256).
 */
export function fingerprintForMatch(cwd: string | null, fileAbs: string, m: SecretMatch): string {
  const relKey = relativeFingerprintKey(fileAbs, cwd);
  const payload = `${relKey}|${m.type}|${m.line}|${m.offset}|${m.matchLength}`;
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

/** Symlinks resolved, falling back to the input when that is not possible. */
function canonical(p: string): string {
  try {
    return fs.realpathSync.native(p);
  } catch {
    return p;
  }
}

/**
 * The path a content fingerprint is keyed on: relative to `root` (the
 * repository root inside git, the scan anchor outside it), with symlinks
 * resolved in the root and in the file's PARENT directory, so a file reached
 * through a linked parent directory keys the same as through its physical
 * path.
 *
 * The leaf is never resolved. A key belongs to the path it was found at: a
 * file whose working copy is a link to another file is keyed on its own name,
 * never on the target's (audit 2026-10-18, review of N1). Resolving the leaf
 * let a head file swapped for a link to a baselined file borrow that file's
 * accepted key, which is exactly the "a copy into another file is a new key"
 * rule below, defeated by a working-tree change.
 */
export function contentRelPath(fileAbs: string, root: string): string {
  const abs = path.resolve(fileAbs);
  const file = path.join(canonical(path.dirname(abs)), path.basename(abs));
  return relativeFingerprintKey(file, canonical(path.resolve(root)));
}

/** The raw matched text of a value-bearing match, or undefined for a header-only one. */
function rawValue(m: SecretMatch): string | undefined {
  if (m.valueDigest === undefined) return undefined;
  const holder = m[MATCH_VALUE];
  if (holder === undefined) {
    // A match that claims a value but does not carry one lost its holder on
    // the way (or was not built by the scanner). Refuse rather than publish
    // (or match) a key for nothing.
    throw new Error(
      `vault-guard: a ${m.type} match carries a valueDigest but not the matched value it was taken from. ` +
        'The value travels on the match object under a symbol and is lost by structuredClone, ' +
        'postMessage (worker threads) and a JSON round-trip; a content fingerprint, formatJson, formatSarif ' +
        'and applyBaseline need it. Pass the SecretMatch objects the scanner returned (object spreads keep ' +
        'the value), or delete valueDigest from a match you rebuilt so it is treated as having no content key.',
    );
  }
  return holder.reveal();
}

/**
 * Content fingerprint for a value-bearing match (`vg-fp-v3`):
 * `scrypt(raw match, salt = "vg-fp-v3" NUL relpath NUL rule)`, see
 * {@link contentFingerprintV3}.
 *
 * It does not depend on the line or offset, so moving a finding keeps its key,
 * while a rename, a copy into another file or a different value is a new key.
 * Undefined for a match that carries no value digest (a header-only rule),
 * which never gets a content key: its match text is the same for every key.
 *
 * With `run`, the key comes from that run's memo and is undefined once the
 * run's derivation cap is reached (see {@link ContentKeyRun}). Without one,
 * it is derived directly, every call.
 */
export function contentFingerprintForMatch(
  root: string,
  fileAbs: string,
  m: SecretMatch,
  run?: ContentKeyRun,
): string | undefined {
  if (m.valueDigest === undefined) return undefined;
  return contentFingerprintAtPath(contentRelPath(fileAbs, root), m, run);
}

/**
 * {@link contentFingerprintForMatch} for a caller that already holds the
 * content-relative path (the group builder, which keys every member of a
 * group on one path).
 */
export function contentFingerprintAtPath(relPath: string, m: SecretMatch, run?: ContentKeyRun): string | undefined {
  const raw = rawValue(m);
  if (raw === undefined) return undefined;
  return run ? run.get(relPath, m.type, raw) : contentFingerprintV3(relPath, m.type, raw);
}

/**
 * The content key from its three parts: the path relative to the content
 * root, the rule id and the RAW matched text (not a digest of it). Exposed
 * for the baseline writer and tests.
 */
export function contentFingerprint(relPath: string, rule: string, value: string): string {
  return contentFingerprintV3(relPath, rule, value);
}

/**
 * Derive, concurrently and within `run`'s cap, the content fingerprint of
 * every value-bearing match in `results`, keyed on `root` as
 * {@link contentFingerprintForMatch} keys them, so the synchronous readers
 * that follow (baseline, JSON, SARIF, groups) find them in `run`. Matches are
 * taken in result order, so which findings fall past the cap is
 * deterministic. Returns `run` for chaining.
 */
export async function primeContentFingerprints(
  root: string,
  results: ReadonlyArray<{ file: string; matches: SecretMatch[] }>,
  run: ContentKeyRun = new ContentKeyRun(),
): Promise<ContentKeyRun> {
  const items: ContentKeyInput[] = [];
  for (const r of results) {
    let rel: string | undefined;
    for (const m of r.matches) {
      const raw = rawValue(m);
      if (raw === undefined) continue;
      rel ??= contentRelPath(r.file, root);
      items.push({ relPath: rel, rule: m.type, raw });
    }
  }
  await run.prime(items);
  return run;
}

/**
 * The `vg-fp-v2` key an older release would have written for this match, for
 * the baseline reader's compatibility path only (throughout 1.15.x, dropped
 * no earlier than 1.16.0). Computed in-process
 * and never written out. Undefined for a header-only match.
 */
export function legacyContentFingerprintForMatch(
  root: string,
  fileAbs: string,
  m: SecretMatch,
): string | undefined {
  const raw = rawValue(m);
  if (raw === undefined) return undefined;
  return legacyContentFingerprintV2(contentRelPath(fileAbs, root), m.type, raw);
}

/**
 * The positional fingerprint with its path taken relative to the CONTENT
 * root rather than the run's anchor. Used only for baseline entries of
 * header-only rules, which sit in the same `entries` list as content keys and
 * must therefore be anchored the same way, so a run from a subdirectory reads
 * them the same as a run from the root.
 */
export function rootPositionalFingerprint(root: string, fileAbs: string, m: SecretMatch): string {
  const payload = `${contentRelPath(fileAbs, root)}|${m.type}|${m.line}|${m.offset}|${m.matchLength}`;
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}
