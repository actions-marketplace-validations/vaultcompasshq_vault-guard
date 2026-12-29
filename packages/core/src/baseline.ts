import fs from 'fs';
import path from 'path';
import { createHash } from 'crypto';
import type { MatchSource, SecretMatch } from './types';
import type { FileScanResult } from './scan-output';
import { listConfigSearchDirs } from './config';
import {
  ControlFileReadError,
  readRegularFileNoFollow,
  refusalWhat,
  type NoFollowRead,
} from './utils/read-no-follow';
import {
  fingerprintForMatch,
  contentFingerprintForMatch,
  contentRelPath,
  legacyContentFingerprintForMatch,
  rootPositionalFingerprint,
} from './match-fingerprint';
import { ContentKeyRun, legacyFileDigestSha256 } from './value-digest';

/** Default baseline filename (same discovery walk as `.vault-guard.json`). */
export const BASELINE_FILENAME = '.vault-guard.baseline.json';

/**
 * What a run says when a baseline entry matched only in an old format: a
 * `vg-fp-v2` content key, or a plain SHA-256 `file_digest` (see
 * {@link applyBaseline}). Shared by the text line and the `baseline.outdated`
 * diagnostic.
 */
export const BASELINE_OUTDATED_DETAIL =
  'Entries in that format are honoured throughout 1.15.x and dropped no earlier than 1.16.0. ' +
  'Regenerate the file with ' +
  '"vault-guard baseline --write" from the repository root and commit it through review.';

export interface BaselineFileV1 {
  version: 1;
  fingerprints: string[];
  entries?: BaselineEntry[];
}

export type BaselineSeverity = SecretMatch['severity'];

const SEVERITY_RANK: Record<BaselineSeverity, number> = { low: 1, medium: 2, high: 3, critical: 4 };

function isBaselineSeverity(v: unknown): v is BaselineSeverity {
  return typeof v === 'string' && Object.prototype.hasOwnProperty.call(SEVERITY_RANK, v);
}

/**
 * One accepted finding in the `entries` list.
 *
 * For a value-bearing rule `fingerprint` is the content fingerprint
 * (`vg-fp-v3`; an entry an older release wrote holds the `vg-fp-v2` form,
 * which the reader still accepts throughout 1.15.x, dropped no earlier than
 * 1.16.0, see
 * {@link applyBaseline}). For a header-only rule it is the positional fingerprint taken
 * relative to the content root, and `file_digest` (`vg-fd-v2`, a scrypt digest
 * of the file's raw bytes; an entry an older release wrote holds their plain
 * SHA-256, accepted for the same window) must match too. Which of
 * the two applies is decided by the CURRENT rule table at read time, never by
 * the entry's shape.
 */
export interface BaselineEntry {
  fingerprint: string;
  /** Null when the stored severity is missing or unknown: the entry then suppresses nothing. */
  severity: BaselineSeverity | null;
  /** How many matches with this key the entry may suppress. */
  count: number;
  rule?: string;
  file?: string;
  line?: number;
  file_digest?: string;
}

export interface LoadBaselineOutcome {
  /** Absolute path of the baseline file that was read, if any. */
  sourcePath?: string;
  /** The positional list. Used for matching only when `entries` is null. */
  fingerprints: Set<string>;
  /**
   * The `entries` list. Null when the file has none, which means positional
   * matching as before 1.10. An empty array (including a malformed list) means
   * entries mode with nothing to suppress: it never falls back to positional.
   */
  entries?: BaselineEntry[] | null;
  /** Present when a baseline file existed but JSON was invalid or wrong shape. */
  parseError?: string;
}

/**
 * The value of a baseline's top-level `content_fingerprint_format` field when
 * every content entry in it is `vg-fp-v3`. Written by `baseline --write` from
 * the release that introduced v3; a file without it may hold `vg-fp-v2` keys.
 */
export const BASELINE_CONTENT_FORMAT = 'vg-fp-v3';

/**
 * The value of a baseline's top-level `file_digest_format` field when every
 * `file_digest` in it is `vg-fd-v2`. Written by `baseline --write` from the
 * release that introduced the slow file digest; a file without it may hold
 * plain SHA-256 digests.
 */
export const BASELINE_FILE_DIGEST_FORMAT = 'vg-fd-v2';

/** The parsed form of one baseline document. */
export interface ParsedBaseline {
  fingerprints: Set<string>;
  entries: BaselineEntry[] | null;
  parseError?: string;
  /** The top-level `content_fingerprint_format` string, when present. */
  contentFormat?: string;
  /** The top-level `file_digest_format` string, when present. */
  fileDigestFormat?: string;
}

/**
 * Parse an `entries` value. Returns the entries, or an error for the whole
 * list (not an array, an entry that is not an object, a missing or non-string
 * fingerprint, a count that is not a positive integer). An individual entry
 * whose severity is missing or unknown is kept with severity null, so it
 * suppresses nothing, and is named in `warnings`.
 */
function parseEntries(value: unknown): { entries: BaselineEntry[]; error?: string; warnings: string[] } {
  if (!Array.isArray(value)) {
    return { entries: [], error: 'entries must be an array', warnings: [] };
  }
  const entries: BaselineEntry[] = [];
  const warnings: string[] = [];
  for (let i = 0; i < value.length; i++) {
    const e = value[i] as unknown;
    if (!e || typeof e !== 'object' || Array.isArray(e)) {
      return { entries: [], error: `entries[${i}] is not an object`, warnings: [] };
    }
    const o = e as Record<string, unknown>;
    if (typeof o.fingerprint !== 'string' || o.fingerprint.length === 0) {
      return { entries: [], error: `entries[${i}] has no string fingerprint`, warnings: [] };
    }
    if (typeof o.count !== 'number' || !Number.isInteger(o.count) || o.count < 1) {
      return { entries: [], error: `entries[${i}] count must be a positive integer`, warnings: [] };
    }
    const severity = isBaselineSeverity(o.severity) ? o.severity : null;
    if (severity === null) {
      const where = typeof o.file === 'string' ? ` (${o.file}${typeof o.line === 'number' ? `:${o.line}` : ''})` : '';
      warnings.push(
        `entries[${i}]${where} has severity ${JSON.stringify(o.severity ?? null)}, not one of ` +
          'critical, high, medium, low, so it suppresses nothing',
      );
    }
    entries.push({
      fingerprint: o.fingerprint,
      severity,
      count: o.count,
      ...(typeof o.rule === 'string' ? { rule: o.rule } : {}),
      ...(typeof o.file === 'string' ? { file: o.file } : {}),
      ...(typeof o.line === 'number' ? { line: o.line } : {}),
      ...(typeof o.file_digest === 'string' ? { file_digest: o.file_digest } : {}),
    });
  }
  return { entries, warnings };
}

/**
 * Parse one baseline document. Shared by the working-tree load below and by
 * the base-ref load in pull-request mode, so the two sides of a base-versus-
 * head comparison are read by the same code and cannot drift apart.
 *
 * Never throws: a malformed baseline yields an empty fingerprint set and a
 * `parseError`, which is the fail-closed direction (nothing is suppressed) and
 * is reported rather than swallowed. A malformed `entries` list likewise
 * suppresses nothing: it does NOT fall back to `fingerprints`, because a
 * fallback would let one broken key quietly restore the weaker positional
 * matching.
 */
export function parseBaselineText(raw: string): ParsedBaseline {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object') {
      return { fingerprints: new Set(), entries: null, parseError: 'not an object' };
    }
    const v = (parsed as { version?: unknown }).version;
    const fps = (parsed as { fingerprints?: unknown }).fingerprints;
    if (v !== 1) {
      // The found value is not echoed: it is file content.
      return { fingerprints: new Set(), entries: null, parseError: 'unsupported version (expected 1)' };
    }
    if (!Array.isArray(fps)) {
      return { fingerprints: new Set(), entries: null, parseError: 'fingerprints must be an array' };
    }
    const out = new Set<string>();
    for (const x of fps) {
      if (typeof x === 'string' && x.length > 0) out.add(x);
    }
    if (!Object.prototype.hasOwnProperty.call(parsed, 'entries')) {
      return { fingerprints: out, entries: null };
    }
    const { entries, error, warnings } = parseEntries((parsed as { entries?: unknown }).entries);
    if (error !== undefined) {
      return { fingerprints: out, entries: [], parseError: `${error}; nothing is suppressed` };
    }
    const format = (parsed as { content_fingerprint_format?: unknown }).content_fingerprint_format;
    const digestFormat = (parsed as { file_digest_format?: unknown }).file_digest_format;
    return {
      fingerprints: out,
      entries,
      ...(typeof format === 'string' ? { contentFormat: format } : {}),
      ...(typeof digestFormat === 'string' ? { fileDigestFormat: digestFormat } : {}),
      ...(warnings.length > 0 ? { parseError: warnings.join('; ') } : {}),
    };
  } catch {
    // Never the engine's message: on Node 22 it quotes the start of the input,
    // and a baseline path can be made to hold anything (design 2026-10-12, 4.2).
    return { fingerprints: new Set(), entries: null, parseError: 'could not be parsed as JSON' };
  }
}

/**
 * The baseline path is a link, or not a regular file. A scan or a write that
 * meets one is could-not-run (exit 2): vault-guard never follows a link on a
 * control file.
 */
export class BaselineRefusedError extends Error {
  constructor(
    readonly filePath: string,
    readonly what: 'symlink' | 'not-a-file',
  ) {
    super(
      `Cannot read the baseline: ${BASELINE_FILENAME} at ${filePath} ${refusalWhat(what)}. ` +
        'vault-guard never follows a link on a control file, because a committed link can point ' +
        'anywhere on this machine. Replace it with the file itself (git rm the link, then run ' +
        'vault-guard baseline --write). Nothing was scanned.',
    );
    this.name = 'BaselineRefusedError';
  }
}

/**
 * Walk the same directories as {@link loadConfig} and load the nearest
 * `.vault-guard.baseline.json`, never through a link: a link (a dangling one
 * included) throws {@link BaselineRefusedError}. No existence check runs
 * first, so a refused link stops the walk.
 */
export function loadBaseline(startDir: string = process.cwd()): LoadBaselineOutcome {
  const dirs = listConfigSearchDirs(startDir);
  for (const dir of dirs) {
    const filePath = path.join(dir, BASELINE_FILENAME);
    let r: NoFollowRead;
    try {
      r = readRegularFileNoFollow(filePath);
    } catch (e) {
      const code = e instanceof ControlFileReadError ? e.code : 'EUNKNOWN';
      return { sourcePath: filePath, fingerprints: new Set(), parseError: `read failed (${code})` };
    }
    if (r.kind === 'absent') continue;
    if (r.kind === 'refused') throw new BaselineRefusedError(filePath, r.what);
    return { sourcePath: filePath, ...parseBaselineText(r.text) };
  }

  return { fingerprints: new Set() };
}

export function filterResultsByBaseline(
  cwd: string | null,
  results: FileScanResult[],
  baseline: Set<string>,
): { results: FileScanResult[]; suppressed: number } {
  if (baseline.size === 0) return { results, suppressed: 0 };

  let suppressed = 0;
  const out: FileScanResult[] = [];

  for (const r of results) {
    const kept: SecretMatch[] = [];
    for (const m of r.matches) {
      const fp = fingerprintForMatch(cwd, r.file, m);
      if (baseline.has(fp)) suppressed++;
      else kept.push(m);
    }
    if (kept.length > 0) out.push({ file: r.file, matches: kept });
  }

  return { results: out, suppressed };
}

/** What the baseline reader needs to know about the run it is filtering. */
export interface BaselineMatchContext {
  /** The run's anchor, which positional fingerprints are relative to. */
  anchor: string | null;
  /** The repository root inside git, the anchor outside it: what entry keys are relative to. */
  contentRoot: string;
  /**
   * The CURRENT rule table's answer for a rule id. The matching kind of an
   * entry is decided by this, never by whether the entry has a file_digest.
   */
  isValueBearing: (ruleId: string) => boolean;
  /**
   * The bytes that were SCANNED for one copy of a file, for a header-only
   * entry's `file_digest`: the blob for a blob match, the disk copy for a
   * `worktree` match. Defaults to the file on disk. The scan keeps these
   * bytes, so the digest is never over different bytes from the ones the
   * finding came from, and nothing is re-read after the scan.
   */
  readBytes?: (file: string, source?: MatchSource, stage?: 2 | 3) => Buffer;
  /**
   * The run's content keys (memo and derivation cap). Defaults to a fresh
   * one for this call. A value-bearing match the cap refused a key cannot be
   * matched by a `vg-fp-v3` entry in this run and stays reported; the same
   * holds for a header-only match whose file the cap refused a `vg-fd-v2`
   * digest.
   */
  contentKeys?: ContentKeyRun;
}

/**
 * SHA-256 hex over a file's raw bytes (no line-ending or encoding
 * normalisation), or null when they cannot be read.
 *
 * @deprecated Returns a plain SHA-256 of the bytes, which is NOT the
 * `file_digest` a baseline holds any more: vault-guard no longer writes this
 * form anywhere, and a baseline entry's digest is now `vg-fd-v2` (scrypt,
 * see `fileDigestV2`). Use the baseline writer (`vault-guard baseline
 * --write`) to produce baseline entries. Kept, unchanged, so that removing a
 * public export is not a break inside 1.x; nothing inside vault-guard calls it.
 */
export function fileDigest(
  file: string,
  readBytes: (file: string) => Buffer = f => fs.readFileSync(f),
): string | null {
  try {
    return createHash('sha256').update(readBytes(file)).digest('hex');
  } catch {
    return null;
  }
}

/**
 * Apply a parsed baseline to the results.
 *
 * Without an `entries` list the positional list is applied exactly as before
 * 1.10. With one, ONLY entries are used:
 *
 *  - a value-bearing match is looked up by its content fingerprint;
 *  - a match from a rule that is not value-bearing (by the current table) is
 *    looked up by its root-relative positional fingerprint, and the entry must
 *    also carry a `file_digest` equal to the `vg-fd-v2` digest of the file's
 *    raw bytes now (no line-ending or encoding normalisation), derived within
 *    the run's cap, once per file copy. An entry without one suppresses
 *    nothing, and so does any entry for a file whose bytes cannot be read;
 *  - an entry suppresses at most `count` matches;
 *  - an entry suppresses a match only if the match's current severity is no
 *    higher than the severity the entry recorded, and never when that severity
 *    was missing or unknown.
 *
 * Compatibility, throughout 1.15.x and dropped no earlier than 1.16.0: a
 * value-bearing match that no
 * `vg-fp-v3` entry suppresses is looked up again by the `vg-fp-v2` key an
 * older release would have written for it, computed here in-process and
 * never written out, under the same count and severity rules. Likewise a
 * header-only match that no `vg-fd-v2` entry suppresses is suppressed by an
 * entry holding the plain SHA-256 of the file's bytes, the `file_digest` an
 * older release wrote. That form is compared first, and when every usable
 * entry at the finding's position holds it the slow digest is not derived; the
 * file still takes its place in the run's cap. Each match suppressed either
 * way is counted in `legacySuppressed` (and the second kind also in
 * `legacyFileDigestSuppressed`), so the run can say the baseline should be
 * regenerated with `vault-guard baseline --write`.
 *
 * Neither old form is a slow derivation, so the run's cap does not apply to
 * it: a finding the cap refused a slow key can still be matched by an entry
 * in an old form. Such an entry has the authority of every other entry of
 * the same baseline.
 */
export function applyBaseline(
  results: FileScanResult[],
  baseline: { fingerprints: Set<string>; entries?: BaselineEntry[] | null },
  ctx: BaselineMatchContext,
): { results: FileScanResult[]; suppressed: number; legacySuppressed: number; legacyFileDigestSuppressed: number } {
  if (baseline.entries === null || baseline.entries === undefined) {
    return {
      ...filterResultsByBaseline(ctx.anchor, results, baseline.fingerprints),
      legacySuppressed: 0,
      legacyFileDigestSuppressed: 0,
    };
  }
  if (baseline.entries.length === 0) {
    return { results, suppressed: 0, legacySuppressed: 0, legacyFileDigestSuppressed: 0 };
  }

  const byKey = new Map<string, Array<{ entry: BaselineEntry; left: number }>>();
  for (const entry of baseline.entries) {
    const list = byKey.get(entry.fingerprint) ?? [];
    list.push({ entry, left: entry.count });
    byKey.set(entry.fingerprint, list);
  }
  const contentKeys = ctx.contentKeys ?? new ContentKeyRun();
  // All keyed by path AND source, so a blob and its disk copy never share a
  // digest. Each is computed only when an entry at the finding's position
  // carries a file_digest to compare with, and then once per file copy.
  const copyKey = (file: string, m: SecretMatch): string => `${file}\0${m.source ?? 'file'}\0${m.stage ?? ''}`;
  // The bytes of one copy of a file, or null when they cannot be read. Only
  // the last copy is held: a file's findings come together, so its digests
  // share one read and no more than one file is kept in memory here.
  let last: { key: string; bytes: Buffer | null } | undefined;
  const bytesOf = (file: string, m: SecretMatch): Buffer | null => {
    const key = copyKey(file, m);
    if (last?.key !== key) {
      let bytes: Buffer | null;
      try {
        bytes = ctx.readBytes ? ctx.readBytes(file, m.source, m.stage) : fs.readFileSync(file);
      } catch {
        bytes = null;
      }
      last = { key, bytes };
    }
    return last.bytes;
  };
  const digests = new Map<string, string | null>();
  const digestOf = (file: string, m: SecretMatch): string | null => {
    const k = copyKey(file, m);
    if (!digests.has(k)) {
      const bytes = bytesOf(file, m);
      // Undefined past the run's cap: the entry then cannot match.
      digests.set(k, bytes === null ? null : (contentKeys.fileDigest(contentRelPath(file, ctx.contentRoot), bytes) ?? null));
    }
    return digests.get(k) ?? null;
  };
  const legacyDigests = new Map<string, string | null>();
  const legacyDigestOf = (file: string, m: SecretMatch): string | null => {
    const k = copyKey(file, m);
    if (!legacyDigests.has(k)) {
      const bytes = bytesOf(file, m);
      legacyDigests.set(k, bytes === null ? null : legacyFileDigestSha256(bytes));
    }
    return legacyDigests.get(k) ?? null;
  };
  // A file matched in the old form takes its place in the run's cap without
  // the derivation. If it did not, whether a later file gets a digest, and so
  // whether its finding is suppressed, would depend on this file's form. The
  // answer cannot change within a run (places are never given back), so it is
  // asked once per file copy.
  const reserved = new Map<string, boolean>();
  const reserveDigest = (file: string, m: SecretMatch): boolean => {
    const k = copyKey(file, m);
    let held = reserved.get(k);
    if (held === undefined) {
      const bytes = bytesOf(file, m);
      held = bytes !== null && contentKeys.reserveFileDigest(contentRelPath(file, ctx.contentRoot), bytes);
      reserved.set(k, held);
    }
    return held;
  };

  let suppressed = 0;
  let legacySuppressed = 0;
  let legacyFileDigestSuppressed = 0;
  const out: FileScanResult[] = [];
  for (const r of results) {
    const kept: SecretMatch[] = [];
    for (const m of r.matches) {
      const valueBearing = ctx.isValueBearing(m.type);
      // The entries under a key whose count and severity let them suppress m.
      const usable = (key: string | undefined) =>
        ((key === undefined ? undefined : byKey.get(key)) ?? []).filter(
          c =>
            c.left > 0 &&
            c.entry.severity !== null &&
            SEVERITY_RANK[m.severity] <= SEVERITY_RANK[c.entry.severity],
        );
      let slot: { entry: BaselineEntry; left: number } | undefined;
      if (valueBearing) {
        slot = usable(contentFingerprintForMatch(ctx.contentRoot, r.file, m, contentKeys))[0];
        if (!slot) {
          // Compatibility with a baseline written before vg-fp-v3 (throughout
          // 1.15.x, dropped no earlier than 1.16.0).
          slot = usable(legacyContentFingerprintForMatch(ctx.contentRoot, r.file, m))[0];
          if (slot) legacySuppressed++;
        }
      } else {
        const bound = usable(rootPositionalFingerprint(ctx.contentRoot, r.file, m)).filter(
          c => c.entry.file_digest !== undefined,
        );
        if (bound.length > 0) {
          // The same window for a file_digest written before vg-fd-v2. The old
          // form is compared first, since it costs one SHA-256: when it is the
          // only form the entries here hold, nothing slow is derived. An entry
          // in the new form is still the one used up when both match.
          const old = legacyDigestOf(r.file, m);
          const legacySlot = old === null ? undefined : bound.find(c => c.entry.file_digest === old);
          const useLegacy =
            legacySlot !== undefined &&
            (!reserveDigest(r.file, m) || bound.every(c => c.entry.file_digest === old));
          if (!useLegacy) {
            const now = digestOf(r.file, m);
            slot = now === null ? undefined : bound.find(c => c.entry.file_digest === now);
          }
          if (!slot && legacySlot) {
            slot = legacySlot;
            legacySuppressed++;
            legacyFileDigestSuppressed++;
          }
        }
      }
      if (slot) {
        slot.left--;
        suppressed++;
      } else {
        kept.push(m);
      }
    }
    if (kept.length > 0) out.push({ file: r.file, matches: kept });
  }
  return { results: out, suppressed, legacySuppressed, legacyFileDigestSuppressed };
}
