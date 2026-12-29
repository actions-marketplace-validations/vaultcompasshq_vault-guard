import path from 'path';
import fs from 'fs';
import { execFileSync } from 'child_process';
import {
  SecretScanner,
  getFilesToScan,
  getFilesToScanAsync,
  buildConfigIgnoreFilter,
  scanTextFileSync,
  MAX_SCAN_FILE_BYTES,
  FileTooLargeError,
  formatJson as formatJsonResults,
  formatSarif as formatSarifResults,
  getPullRequestFilesToScan,
  newPlainFileSetInfo,
  GitContentSource,
  GitError,
  scanFileContent,
  listNamedTrackedFiles,
  inspectWorktree,
  wantsWorktreeCopy,
  resolveNamedLink,
  namedLinkWarning,
  findGitEntryRoot,
  fileSetGitEnv,
  climbsOut,
  cleanGitEnv,
  binaryCandidate,
  confirmsBinary,
  SNIFF_BYTES,
  BINARY_FAMILIES,
  GROUP_LISTED,
  LONG_LINE,
  contentRunCounts,
  demotionText,
  formGroups,
  isTestContextPath,
  BASELINE_FILENAME,
  type MatchGroup,
  type BinaryFamily,
  type BudgetUntrusted,
  type ScanClock,
  type TrackedEntry,
  type JsonOutput,
  type JsonRunMetadata,
  type TrustBaseReport,
  type ContentKeyRun,
  type PullRequestSkips,
  type PlainFileSetInfo,
  type ScanSkipCounts,
  type FileScanResult,
  type Diagnostic,
  type DiagnosticBus,
  type IgnoreDirectiveHits,
} from '@vaultcompass/vault-guard-core';
import chalk from 'chalk';

export type { JsonOutput, JsonRunMetadata };
export interface ScanFormatOptions {
  diagnostics?: Diagnostic[];
  run?: JsonRunMetadata;
  /**
   * Directory the scan actually walked. SARIF uris and JSON `results[].file`
   * are relativized against it so an out-of-tree target does not publish
   * absolute local paths. Fingerprints never use it.
   */
  scanRoot?: string;
  /**
   * Base for `formatJson`'s `file` paths (when no `scanRoot` moves it) and for match fingerprints, and the
   * anchor SARIF resolves `scanRoot` against. Defaults to `process.cwd()`,
   * which is right for a directory scan.
   *
   * A `--staged` run must pass the repository root instead. Its file list
   * comes from the index and therefore spans the whole worktree, including
   * files ABOVE the cwd when the hook runs from a subdirectory. Those fall
   * out of `path.relative(cwd, ...)` and would otherwise be serialized as
   * absolute machine paths, and fingerprinted against a base that changes
   * with whatever directory the caller happened to be standing in.
   */
  cwd?: string;
  /** Root content fingerprints are relative to (the repository root inside git). */
  contentRoot?: string;
  /** Pull-request mode's report, when the run was given `--trust-base`. */
  trustBase?: TrustBaseReport;
  /** The run's primed content keys, so the formatter reuses them. */
  contentKeys?: ContentKeyRun;
}

export function formatJson(results: ScanResult[], opts: ScanFormatOptions = {}): string {
  return formatJsonResults(results, {
    cwd: opts.cwd ?? process.cwd(),
    scanRoot: opts.scanRoot,
    contentRoot: opts.contentRoot,
    diagnostics: opts.diagnostics,
    run: opts.run,
    trustBase: opts.trustBase,
    contentKeys: opts.contentKeys,
  });
}
export function formatSarif(results: ScanResult[], opts: ScanFormatOptions = {}): string {
  return formatSarifResults(results, {
    cwd: opts.cwd ?? process.cwd(),
    scanRoot: opts.scanRoot,
    contentRoot: opts.contentRoot,
    diagnostics: opts.diagnostics,
    run: opts.run,
    trustBase: opts.trustBase,
    contentKeys: opts.contentKeys,
  });
}

/**
 * The directory a SARIF run should treat as `%SRCROOT%`.
 *
 * Only a single target gets its own root. With several targets there is no one
 * directory that contains them all except a common ancestor, and that ancestor
 * is often `/` or the user's home, which would turn every uri into a
 * "relative" path that still spells out the machine's layout. Falling back to
 * the cwd in that case keeps the pre-existing behaviour, where anything
 * outside the cwd simply stays absolute.
 */
export function resolveScanRoot(targetPaths: string[], cwd = process.cwd()): string {
  // The `scan` CLI command's positional is non-variadic, so it never passes
  // more than one path here; this branch exists for programmatic callers of
  // this function that scan several targets at once.
  if (targetPaths.length !== 1) return cwd;
  const abs = path.resolve(cwd, targetPaths[0]);

  // The target becomes the root ONLY when it is genuinely outside cwd. An
  // in-tree absolute target (or one equal to cwd) must not narrow %SRCROOT%
  // to a subdirectory: GitHub Code Scanning resolves %SRCROOT% from its own
  // knowledge of the checkout, which is cwd, so a uri relative to a narrower
  // root would end up naming a different file.
  const rel = path.relative(cwd, abs);
  if (rel === '' || (!climbsOut(rel) && !path.isAbsolute(rel))) return cwd;

  try {
    return fs.statSync(abs).isDirectory() ? abs : path.dirname(abs);
  } catch {
    // Unreadable or missing target: the scan will report nothing for it, so the
    // base does not matter. Its parent is still the closest honest answer.
    return path.dirname(abs);
  }
}

/**
 * The directory that test / documentation / locale path context is judged
 * relative to, for one scan target. NOT the same question as
 * {@link resolveScanRoot}, which picks SARIF's `%SRCROOT%` and returns the cwd
 * whenever the target is inside it. That is wrong for context: an ancestor cwd
 * (a workspace with the repo checked out at `website/`, HOME, or `/` in a
 * container) would put every directory between it and the repo back into the
 * judged path.
 *
 * The root is the git work tree containing the target; failing that, the
 * target directory itself (its parent for a file target). Directories above it
 * never count.
 */
export function resolveContextRoot(target: string, cwd = process.cwd()): string {
  const abs = path.resolve(cwd, target);
  let dir: string;
  try {
    dir = fs.statSync(abs).isDirectory() ? abs : path.dirname(abs);
  } catch {
    dir = path.dirname(abs);
  }
  try {
    // A clean git environment (design 2026-10-12, 2.7): a hook's GIT_DIR or
    // GIT_WORK_TREE must not move the root context is judged against. A
    // `--staged` run passes its own pathRoot and never reaches this.
    const top = execFileSync('git', ['rev-parse', '--show-toplevel'], {
      cwd: dir,
      env: cleanGitEnv(),
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (top) return top;
  } catch {
    // Not a git work tree (or git is missing): fall through to the directory.
  }
  return dir;
}

/**
 * The most one file may weigh and still be scanned (32 MiB, the core constant,
 * which is also what `--staged` allows a blob). Files up to it are read and
 * scanned whole; above it a file is unscannable, never partly scanned.
 */
const MAX_FILE_SIZE = MAX_SCAN_FILE_BYTES;

/**
 * Record a file above the size limit as unscannable. Like an unreadable file it
 * makes the run exit 2, and it carries the exclude entry that would declare it.
 */
function recordTooLarge(
  displayFile: string,
  bytes: number,
  maxBytes: number,
  options: ScanOptions,
  exclude?: string,
): void {
  const reason = `${(bytes / 1024 / 1024).toFixed(1)} MiB: over ${Math.round(maxBytes / 1024 / 1024)} MiB, not scanned`;
  options.unreadable?.push({
    kind: 'too_large',
    file: displayFile,
    reason,
    ...(exclude ? { exclude } : {}),
  });
  options.bus?.add({
    code: 'file.read_error',
    severity: 'error',
    ctx: { file: displayFile, detail: reason },
  });
}

/**
 * Per-file scan budget (ms of CPU time per copy, design 2026-10-17, section
 * 6: the scanning thread's CPU time where Node provides it, otherwise the
 * smaller of process CPU and wall time; a copy over it is scanned once more
 * and is untrusted only when the second pass is over too, or the first was
 * over twice the budget). This is a **post-hoc** detector, NOT a wall-clock
 * bound, and the distinction is load-bearing:
 *
 * Node's regex engine is **synchronous** and cannot be interrupted from
 * JavaScript. There is no point at which this code can abandon, preempt, or
 * time-bound a scan that is already running. The budget is therefore checked
 * AFTER `scanner.scan` / `scanContent` has returned, by comparing elapsed time.
 * A catastrophic pattern still runs to completion and still blocks the process
 * for however long it takes; measured, an 11.3s file scan reports over budget
 * only once those 11.3 seconds have already elapsed.
 *
 * What the budget buys is refusing to TRUST that result: an over-budget file is
 * recorded as unscannable, so the staged path fails closed rather than
 * publishing a "clean" verdict on a file whose scan behaved pathologically.
 * The built-in regex bounds are what actually bound time; this catches the case
 * where a future pattern edit or a user `extra_pattern` reintroduces a runaway
 * shape. Generous on purpose: a normal file scans in single-digit milliseconds.
 */
const DEFAULT_SCAN_BUDGET_MS = 5000;

export type ScanResult = FileScanResult;

/**
 * Fold one file's inline ignore-directive suppressions into the run total and,
 * when any occurred, emit a `suppression.inline` diagnostic naming the
 * suppressed line numbers. A suppression is the user's own decision, and a
 * scanner that can be silenced without saying so manufactures false
 * confidence, so this is emitted rather than discarded.
 */
function recordInlineSuppression(
  hits: IgnoreDirectiveHits,
  displayFile: string,
  options: ScanOptions,
): void {
  if (hits.count === 0) return;
  if (options.inlineSuppressed) {
    options.inlineSuppressed.count += hits.count;
    options.inlineSuppressed.criticalVendorAnchored += hits.criticalVendorAnchored ?? 0;
  }
  options.bus?.add({
    code: 'suppression.inline',
    severity: 'warning',
    ctx: {
      file: displayFile,
      lines: [...new Set(hits.lines)].sort((a, b) => a - b),
      count: hits.count,
    },
  });
}

/**
 * Record a file whose scan blew the per-file budget (detected post-hoc, after
 * the synchronous scan returned; see DEFAULT_SCAN_BUDGET_MS). It is folded
 * into the same `unreadable` list an unreadable file uses, so `scanCommand`'s
 * existing fail-closed logic (staged -> exit 2) needs no change, and a distinct
 * `file.scan_timeout` diagnostic states why the file is not trusted. The `kind`
 * discriminator keeps the two apart in output: this file WAS read and scanned,
 * so calling it unreadable would be a lie.
 */
function recordBudgetExceeded(
  displayFile: string,
  u: BudgetUntrusted,
  options: ScanOptions,
  exclude?: string,
): void {
  options.unreadable?.push({
    kind: 'scan_budget',
    file: displayFile,
    reason: u.reason,
    ...(exclude ? { exclude } : {}),
  });
  options.bus?.add({
    code: 'file.scan_timeout',
    severity: 'error',
    ctx: {
      file: displayFile,
      // The deciding measurement, so existing readers keep a meaningful number.
      elapsed_ms: u.elapsedMs,
      first_ms: u.firstMs,
      wall_ms: u.wallMs,
      budget_ms: u.budgetMs,
      measure: u.measure,
      retimed: u.retimed,
    },
  });
}

/** A file whose extension names a binary format and whose bytes are text: scanned, and named. */
function recordTypeMismatch(displayFile: string, family: BinaryFamily, options: ScanOptions): void {
  options.skips?.typeMismatch?.push({ file: displayFile, family });
  options.bus?.add({
    code: 'file.type_mismatch',
    severity: 'warning',
    ctx: { file: displayFile, family },
  });
}

/** Filled by scan runners when provided (files opened for secret scanning, bytes read). */
export interface ScanTelemetryStats {
  filesScanned: number;
  bytesScanned: number;
}

/**
 * One file whose result the run cannot vouch for. Two distinct causes share
 * this list because they have the same consequence (the staged path must fail
 * closed), but they are NOT the same event and output must not conflate them:
 *
 *   - `read_error`: the file was never examined; the read itself failed.
 *   - `scan_budget`: the file WAS read and scanned, but the scan took longer
 *     than the budget, so the result is not trusted. Calling this "could not be
 *     read" would be false.
 */
export interface UnreadableFile {
  /** Which of the two causes produced this entry. Defaults to a read failure. */
  kind?: 'read_error' | 'scan_budget' | 'too_large';
  /** cwd-relative where possible, for display and structured output. */
  file: string;
  /** Why the file's result cannot be trusted. */
  reason: string;
  /**
   * The `ignore.paths` entry that would exclude exactly this file, relative to
   * the root `ignore` patterns are matched against. Absent when the entry is
   * not a file the config could name (a missing target).
   */
  exclude?: string;
}

/**
 * Tallies of what the run declined to open, beyond the pull-request-only
 * counts: the walk's type filter, the config's own `ignore` list, and files the
 * extension rule skips at scan time.
 */
export interface RunSkipCounts extends ScanSkipCounts {
  /** Files skipped because their extension and their first bytes agree on a binary format. */
  binary: number;
  /** {@link binary} by family, every family present. */
  binaryByFamily?: Record<BinaryFamily, number>;
  /** Disk copies confirmed binary whose file was otherwise scanned (the LFS case). */
  binaryWorktreeCopies?: number;
  /** Files with a binary extension whose bytes are text, scanned as text. */
  typeMismatch?: Array<{ file: string; family: BinaryFamily }>;
  /** Files re-timed after a slow first scan, then trusted. */
  retimed?: number;
}

/** A fresh {@link RunSkipCounts} with every count at zero. */
export function newRunSkipCounts(): Required<RunSkipCounts> {
  return {
    typeFiltered: 0,
    configIgnored: 0,
    binary: 0,
    binaryByFamily: Object.fromEntries(BINARY_FAMILIES.map(f => [f, 0])) as Record<BinaryFamily, number>,
    binaryWorktreeCopies: 0,
    typeMismatch: [],
    retimed: 0,
  };
}

/** Count one file skipped by type. */
function recordBinarySkip(family: BinaryFamily, options: ScanOptions): void {
  const s = options.skips;
  if (!s) return;
  s.binary++;
  if (s.binaryByFamily) s.binaryByFamily[family] = (s.binaryByFamily[family] ?? 0) + 1;
}

/**
 * The gitignore-style entry that excludes exactly `file`: its path relative to
 * `root`, anchored with a leading slash so it cannot match a same-named file
 * elsewhere, with the characters gitignore treats as syntax escaped.
 * Undefined when `file` is not under `root`.
 */
export function excludePatternFor(file: string, root: string): string | undefined {
  const rel = path.relative(path.resolve(root), path.resolve(file));
  if (!rel || climbsOut(rel) || path.isAbsolute(rel)) return undefined;
  // Escaped: backslash, star and brackets, which gitignore reads as syntax, and
  // a trailing space, which it strips. NOT escaped: `?`, which already matches
  // itself (an escaped one matches nothing here), and `#` and `!`, which only
  // mean something at the start of a pattern and this one starts with a slash.
  const posix = rel
    .split(path.sep)
    .join('/')
    .replace(/([\\*[\]])/g, '\\$1')
    .replace(/ $/, '\\ ');
  return `/${posix}`;
}

/**
 * One plain sentence for an entry that contains a question mark, which the
 * gitignore matcher reads as "any single character" and cannot match literally,
 * so the entry may also exclude a similarly named file. Empty otherwise.
 */
export function excludeEntryNote(pattern: string): string {
  return pattern.includes('?')
    ? 'the question mark matches any single character in this entry, so it may also exclude a similarly named file'
    : '';
}

/** The entry as it is printed for pasting into the config: a JSON string. */
export function formatExcludeEntry(pattern: string): string {
  return JSON.stringify(pattern);
}

export interface ScanOptions {
  verbose?: boolean;
  maxSize?: number;
  /**
   * `true` (the default) applies the binary rule of the 2026-10-17 design: a
   * file is skipped only when its extension names a binary format AND its own
   * first bytes agree; anything else is scanned as text and a disagreement is
   * counted. `false` scans every file as text with no classification at all.
   */
  skipBinary?: boolean;
  progress?: boolean;
  /**
   * Where the verbose text-format lines of the walk and the scan go (path not
   * found, scan errors, walk warnings, a named link not followed). The scan
   * command collects them so the INCOMPLETE line can be the first thing on
   * stderr (design 2026-10-17, section 7). Defaults to `console.error`.
   */
  warn?: (line: string) => void;
  /** The clock the scan budget is measured with; the core default when absent. */
  scanClock?: ScanClock;
  concurrency?: number;
  bus?: DiagnosticBus;
  stats?: ScanTelemetryStats;
  /**
   * Filled with one entry per file that was reached but could not be read,
   * so its contents were never examined.
   *
   * This is deliberately separate from the `file.read_error` diagnostic that
   * describes the same event. A diagnostic is advisory and gets summarised as
   * "N warning(s)"; this list is what the caller uses to decide whether the
   * run may claim success at all. `scanCommand` treats a non-empty list as
   * fatal (exit 2) on every path: staged, directory and pull-request.
   */
  unreadable?: UnreadableFile[];
  /**
   * Per-file scan budget in milliseconds, checked **post-hoc** (the scan is
   * synchronous and cannot be preempted; see {@link DEFAULT_SCAN_BUDGET_MS}).
   * A file whose scan is found to have exceeded it is recorded in
   * {@link ScanOptions.unreadable} (so the staged path fails closed) and
   * reported via a `file.scan_timeout` error diagnostic; a directory scan keeps
   * going. Defaults to {@link DEFAULT_SCAN_BUDGET_MS}.
   */
  scanBudgetMs?: number;
  /** Filled with what the run skipped without opening, so it can be reported. */
  skips?: RunSkipCounts;
  /**
   * Combined gitignore-style patterns from `config.ignore.paths` and
   * `config.ignore.patterns`. Applied to every file before scanning so that
   * `.vault-guard.json` `ignore` entries are honoured uniformly across
   * directory scans and staged-file scans.
   */
  configIgnorePatterns?: string[];
  /**
   * When true, read each path's staged blob by the object id the staged
   * listing named (`git cat-file --batch`, never `git show :path`), so
   * `--staged` matches what will actually be committed -- including `AD`
   * (added in index, deleted in worktree) and partially staged files.
   */
  fromGitIndex?: boolean;
  /** Repo root for `fromGitIndex` (defaults to `process.cwd()`). */
  cwd?: string;
  /**
   * Directory test / documentation / locale path context is judged relative
   * to. Defaults to `cwd` for a file list and to {@link resolveScanRoot} for a
   * directory scan, so directories ABOVE the scanned tree (a runner workspace
   * named `docs`, a temp dir named `loadtest`) can never count as context.
   */
  pathRoot?: string;
  /**
   * Accumulates the total number of findings suppressed by inline
   * `vault-guard: ignore-line` / `ignore-next-line` directives across every
   * file scanned. Each such file also emits a `suppression.inline` diagnostic
   * (via {@link ScanOptions.bus}) naming its suppressed line numbers. Left
   * untouched when absent, so callers that do not report suppressions pay
   * nothing.
   */
  inlineSuppressed?: { count: number; criticalVendorAnchored: number };
  /**
   * Placeholder values the scanner declined. Not a user suppression.
   * Locations name the file and line and never the value.
   */
  placeholderSkips?: { count: number; locations: Array<{ file: string; line: number }> };
  /**
   * Pull-request mode's file set. When present, a directory target's file list
   * is the tracked files intersected with the walk's own filtering, rather than
   * a filesystem walk filtered by the gitignore tester -- so a `.gitignore` the
   * pull request added cannot remove a tracked file from the scan, and the
   * vendored-directory names are anchored to the scan root.
   *
   * A file target named explicitly on the command line is unaffected: the user
   * asked for that file by name, and there is nothing for a head-side ignore
   * rule to hide behind.
   */
  pullRequest?: {
    /** Absolute paths of the head tree's regular files, from `git ls-tree`. */
    headTreeFiles: string[];
    /** The HEAD tree blob of each of those files, which is what is read. */
    headBlobs?: Map<string, string>;
    /** The repository root the head tree belongs to. */
    repoRoot?: string;
    /** Filled with what the run declined to look at, and why. */
    skipped: PullRequestSkips;
  };
  /**
   * Filled, on a plain directory scan, with where the file set came from (git
   * or the walk) and what the run must report about it. Tracked files it lists
   * as unreadable are recorded in {@link ScanOptions.unreadable}, so the run
   * exits 2 over them.
   */
  plainFileSet?: PlainFileSetInfo;
  /** Filled with every file actually opened and scanned, for the run's counts. */
  scannedFiles?: Set<string>;
  /** Filled with every file that has a finding and sits in a test path, judged against the scan's own root. */
  testPathFiles?: Set<string>;
  /**
   * The tracked-content reader for a `--staged` run, built from the staged
   * listing so the blobs are read by the object ids that listing named. Built
   * here when absent.
   */
  contentSource?: GitContentSource;
  /** Filled with where content came from and what the run must say about it. */
  content?: ContentReport;
}

/**
 * What the run learned about where it read content from (design 2026-10-12,
 * section 2), for the run fields, the text lines and the baseline.
 */
export interface ContentReport {
  /** Tracked files whose disk copy was scanned as well as the blob. */
  worktreeCopies: Set<string>;
  /** Disk copies whose declared encoding could not be honoured. */
  undecodable: Array<{ file: string; encoding: string }>;
  /** Raw bytes of each copy that produced a header-only match, by `copyKey`. */
  kept: Map<string, Buffer>;
  /** Files whose content came from a git blob. */
  blobFiles: number;
  /** Body bytes piped through `cat-file` for head reads; for the bench, never an output field. */
  headReadBytes: number;
}

/** A fresh, empty {@link ContentReport}. */
export function newContentReport(): ContentReport {
  return { worktreeCopies: new Set(), undecodable: [], kept: new Map(), blobFiles: 0, headReadBytes: 0 };
}

/** What a working-tree entry is, when it is not a regular file. */
type DiskEntryKind = 'symlink' | 'directory' | 'other';

/** The kind, as the run's messages say it. */
const DISK_KIND_LABEL: Record<DiskEntryKind, string> = {
  symlink: 'a symlink',
  directory: 'a directory',
  other: 'something other than a file, a directory or a symlink',
};

function diskEntryKind(st: fs.Stats): DiskEntryKind {
  if (st.isSymbolicLink()) return 'symlink';
  if (st.isDirectory()) return 'directory';
  return 'other';
}

/**
 * The warning for a head-tree regular file whose working-tree entry is not a
 * regular file, after its HEAD blob was chosen instead (audit 2026-10-18, N1).
 */
function warnDiskNotRegular(
  display: string,
  kind: DiskEntryKind,
  options: ScanOptions,
  emit: ((line: string) => void) | undefined,
): void {
  const message =
    `${display}: the head tree records a regular file, but the working-tree entry is ${DISK_KIND_LABEL[kind]}; ` +
    'the committed blob was scanned and the working-tree entry was not read';
  emit?.(chalk.yellow(`Warning: ${message}`));
  options.bus?.add({
    code: 'symlink.not_followed',
    severity: 'warning',
    ctx: { file: display, reason: `working-tree entry is ${DISK_KIND_LABEL[kind]}`, detail: message },
  });
}

/** The sink for verbose text-format lines: the collector when given, else stderr. */
function emitter(options: ScanOptions): (line: string) => void {
  return options.warn ?? ((line: string) => console.error(line));
}

/**
 * Read a file's content through the run's content source and fold what it
 * found into the run's counters. Returns the matches, or undefined when the
 * file was recorded as unscannable. A GitError propagates: a git failure while
 * reading tracked content is could-not-run, never a fall back to the disk.
 */
async function scanOneFile(
  scanner: SecretScanner,
  file: string,
  display: string,
  exclude: string | undefined,
  pathRoot: string,
  content: GitContentSource | undefined,
  options: ScanOptions,
  maxSize: number,
  scanBudgetMs: number,
): Promise<ScanResult | null | undefined> {
  const entry = content?.entryFor(path.resolve(file));
  const hits: IgnoreDirectiveHits = { count: 0, lines: [] };
  const placeholderSkips = options.placeholderSkips ? { count: 0, lines: [] as number[] } : undefined;
  const outcome = await scanFileContent(scanner, file, entry, entry ? content : undefined, {
    pathRoot,
    maxBytes: maxSize,
    ignoreHits: hits,
    ...(placeholderSkips ? { placeholderSkips } : {}),
    // One classifier for every mode (design 2026-10-17, 4.1), applied per copy.
    classify: options.skipBinary !== false,
    budgetMs: scanBudgetMs,
    ...(options.scanClock ? { clock: options.scanClock } : {}),
  });
  if (outcome.skippedByType) {
    recordBinarySkip(outcome.skippedByType.family, options);
    return null;
  }
  if (outcome.failure?.kind === 'too_large') {
    recordTooLarge(display, outcome.failure.bytes, maxSize, options, exclude);
    return undefined;
  }
  if (outcome.failure?.kind === 'read_error') {
    options.unreadable?.push({
      kind: 'read_error',
      file: display,
      reason: outcome.failure.reason,
      ...(exclude ? { exclude } : {}),
    });
    options.bus?.add({
      code: 'file.read_error',
      severity: 'error',
      ctx: { file: display, detail: outcome.failure.reason },
    });
    return undefined;
  }
  if (options.stats) {
    options.stats.filesScanned += 1;
    options.stats.bytesScanned += outcome.bytesRead;
  }
  options.scannedFiles?.add(file);
  recordInlineSuppression(hits, display, options);
  if (options.placeholderSkips && placeholderSkips && placeholderSkips.count > 0) {
    options.placeholderSkips.count += placeholderSkips.count;
    for (const line of placeholderSkips.lines) {
      options.placeholderSkips.locations.push({ file: display, line });
    }
  }
  const report = options.content;
  if (report) {
    if (entry) report.blobFiles++;
    for (const [k, v] of outcome.kept) report.kept.set(k, v);
    if (outcome.worktreeScanned) report.worktreeCopies.add(file);
  }
  if (outcome.undecodable !== undefined) {
    report?.undecodable.push({ file: display, encoding: outcome.undecodable });
    options.bus?.add({
      code: 'encoding.unsupported',
      severity: 'warning',
      ctx: { file: display, encoding: outcome.undecodable },
    });
  }
  if (outcome.typeMismatch) recordTypeMismatch(display, outcome.typeMismatch.family, options);
  if (outcome.binaryCopiesSkipped > 0 && options.skips) {
    options.skips.binaryWorktreeCopies = (options.skips.binaryWorktreeCopies ?? 0) + outcome.binaryCopiesSkipped;
  }
  // The budget is decided in core, so the CLI and MCP cannot drift apart.
  if (outcome.untrusted) recordBudgetExceeded(display, outcome.untrusted, options, exclude);
  if (outcome.retimed && options.skips) options.skips.retimed = (options.skips.retimed ?? 0) + 1;
  if (outcome.matches.length === 0) return null;
  if (options.testPathFiles && isTestContextPath(file, pathRoot)) options.testPathFiles.add(file);
  return {
    file,
    matches: outcome.matches,
    ...(outcome.worktreeScanned && content ? { bothCopies: content.blobSource } : {}),
  };
}

/**
 * Scan an explicit list of files (e.g. paths from \`git diff --cached\`).
 * Without `fromGitIndex`, skips missing worktree paths. With `fromGitIndex`,
 * reads staged blobs so deleted worktree files are still scanned.
 */
export async function scanFileListAsync(
  files: string[],
  scanner: SecretScanner,
  options: ScanOptions = {}
): Promise<ScanResult[]> {
  const {
    verbose = false,
    maxSize = MAX_FILE_SIZE,
    progress = false,
    concurrency = 10,
    configIgnorePatterns = [],
    fromGitIndex = false,
    cwd = process.cwd(),
    scanBudgetMs = DEFAULT_SCAN_BUDGET_MS,
  } = options;
  const emit = emitter(options);
  // Context (test / docs / locale) is judged relative to this, never on the
  // absolute path: the checkout's own location is not evidence about a file.
  // With no root given it is each file's own git work tree (memoised per
  // directory), NOT the process cwd: a cwd above the repository would put every
  // directory between the two back into the judged path.
  const rootByDir = new Map<string, string>();
  const pathRootFor = (file: string): string => {
    if (options.pathRoot !== undefined) return options.pathRoot;
    const dir = path.dirname(path.resolve(cwd, file));
    let root = rootByDir.get(dir);
    if (root === undefined) {
      root = resolveContextRoot(dir, cwd);
      rootByDir.set(dir, root);
    }
    return root;
  };

  // Apply config ignore patterns to the explicit file list (e.g. staged files).
  // buildConfigIgnoreFilter matches relative to cwd so patterns like
  // `packages/**/__tests__/**` work identically for staged and directory scans.
  const configIgnoreTester =
    configIgnorePatterns.length > 0
      ? buildConfigIgnoreFilter(configIgnorePatterns, cwd)
      : null;
  const filteredFiles = configIgnoreTester
    ? files.filter(f => {
        if (!configIgnoreTester(f)) return true;
        if (options.skips) options.skips.configIgnored++;
        return false;
      })
    : files;

  const results: ScanResult[] = [];

  // `--staged` reads each file's index blob by the object id the staged
  // listing named, through the shared batch reader, with the INHERITED git
  // environment (a hook's index, a GIT_DIR-only repository). A blob is
  // skipped as binary only when its extension and its own first bytes agree
  // (design 2026-10-17, 4.4); the head read goes through the same reader and
  // environment. The size limit is on the raw blob (from `cat-file
  // --batch-check`), never on decoded text, and applies to anything scanned.
  // The caller builds the content source from the staged listing it already
  // ran (scan.ts does), and closes it, so the blobs are read by exactly the
  // object ids that listing named.
  const content: GitContentSource | undefined = fromGitIndex ? options.contentSource : undefined;
  if (fromGitIndex) {
    if (content === undefined) {
      throw new Error('scanFileListAsync: fromGitIndex needs options.contentSource built from the staged listing');
    }
    // Every file: a candidate's blob is read too, for its head.
    content.prepare(filteredFiles);
  }

  const scanFile = async (file: string): Promise<void> => {
    const pathRoot = pathRootFor(file);
    const exclude = excludePatternFor(file, cwd);
    const display = fromGitIndex ? path.relative(cwd, file).split(path.sep).join('/') : path.relative(cwd, file);
    try {
      if (fromGitIndex) {
        if (content?.entryFor(file) === undefined) {
          throw new Error(`No staged (stage 0) blob found for ${display}`);
        }
      } else {
        if (!fs.existsSync(file)) return;
        const st = await fs.promises.stat(file);
        if (!st.isFile()) return;
      }
      const r = await scanOneFile(
        scanner,
        file,
        display,
        exclude,
        pathRoot,
        fromGitIndex ? content : undefined,
        options,
        maxSize,
        scanBudgetMs,
      );
      if (r) results.push(r);
    } catch (error) {
      if (error instanceof GitError) throw error;
      // A staged blob over the limit: the same record, wording and exclude as a
      // file over the limit on disk.
      if (error instanceof FileTooLargeError) {
        recordTooLarge(path.relative(cwd, file), error.bytes, error.maxBytes, options, exclude);
        return;
      }
      options.unreadable?.push({
        kind: 'read_error',
        file: path.relative(cwd, file),
        reason: String(error),
        ...(exclude ? { exclude } : {}),
      });
      if (options.bus) {
        options.bus.add({
          code: 'file.read_error',
          severity: 'error',
          ctx: { file: path.relative(cwd, file), detail: String(error) },
        });
      }
      if (verbose) {
        emit(`${chalk.red('❌ Error scanning file:')} ${chalk.white(path.relative(cwd, file))}`);
        emit(chalk.gray(String(error)));
      }
    }
  };

  for (let i = 0; i < filteredFiles.length; i += concurrency) {
    const batch = filteredFiles.slice(i, i + concurrency);
    await Promise.all(batch.map(scanFile));

    if (progress && filteredFiles.length > 10) {
      const percent = Math.round(((i + batch.length) / filteredFiles.length) * 100);
      process.stderr.write(`\r${chalk.gray(`Scanning... ${percent}%`)}`);
    }
  }

  // End the progress line with a newline, so nothing written to stderr after
  // it lands on the same physical line (design 2026-10-17, section 7).
  if (progress && filteredFiles.length > 10) {
    process.stderr.write('\n');
  }
  if (options.content && content) options.content.headReadBytes += content.headReadBytes;

  return results;
}

/** Fold one directory target's file-set report into the run's. */
function mergePlainFileSetInfo(into: PlainFileSetInfo, from: PlainFileSetInfo): void {
  if (from.fileSet !== undefined) {
    into.fileSet =
      into.fileSet === undefined || into.fileSet === from.fileSet ? from.fileSet : 'walk';
  }
  for (const f of from.trackedFiles) into.trackedFiles.add(f);
  for (const f of from.trackedIgnored) into.trackedIgnored.add(f);
  for (const f of from.trackedNestedVendored) into.trackedNestedVendored.add(f);
  for (const n of from.vendoredDirNames) into.vendoredDirNames.add(n);
  into.trackedMissing.push(...from.trackedMissing);
  into.unreadable.push(...from.unreadable);
  for (const [k, v] of from.blobs) into.blobs.set(k, v);
  for (const f of from.worktreeAlso) into.worktreeAlso.add(f);
}

/**
 * Scan files with proper filtering and error handling (async version)
 * This is the shared scanning logic used by both scan and check commands
 */
export async function scanFilesAsync(
  targetPaths: string[],
  scanner: SecretScanner,
  options: ScanOptions = {}
): Promise<ScanResult[]> {
  const {
    verbose = false,
    maxSize = MAX_FILE_SIZE,
    progress = false,
    concurrency = 10, // Scan 10 files at a time by default
    scanBudgetMs = DEFAULT_SCAN_BUDGET_MS,
  } = options;
  const emit = emitter(options);

  const results: ScanResult[] = [];

  // Tracked content is read from git (design 2026-10-12, section 2): the
  // index blob in a plain scan, the HEAD tree blob under --trust-base.
  const blobSource: 'index' | 'head' = options.pullRequest ? 'head' : 'index';
  const gitEnv = fileSetGitEnv();
  const content = new GitContentSource(blobSource, gitEnv);
  const insideGit = (dir: string): boolean => findGitEntryRoot(dir) !== null;

  // Tracked files named on the command line: one listing per repository named
  // into, before any target is scanned.
  const namedFiles: string[] = [];
  for (const targetPath of targetPaths) {
    try {
      const lst = await fs.promises.lstat(targetPath);
      if (lst.isFile() || lst.isSymbolicLink()) namedFiles.push(path.resolve(targetPath));
    } catch {
      // Reported per target below.
    }
  }
  if (namedFiles.length > 0) {
    content.add(listNamedTrackedFiles(namedFiles, blobSource, gitEnv, insideGit));
  }

  // The pull-request content plan: the HEAD blobs, plus one status and one
  // check-attr for the repository, so a disk copy that differs from HEAD (or
  // a filtered file) is scanned as well.
  let prPlanned = false;
  const planPullRequest = (): void => {
    if (prPlanned || !options.pullRequest) return;
    prPlanned = true;
    const pr = options.pullRequest;
    if (!pr.headBlobs || !pr.repoRoot) return;
    const root = pr.repoRoot;
    const rels = [...pr.headBlobs.keys()].map(f => path.relative(root, f).split(path.sep).join('/'));
    const inspection = inspectWorktree(root, ':(literal).', rels, gitEnv);
    const entries = new Map<string, TrackedEntry>();
    for (const [file, oid] of pr.headBlobs) {
      if (namedFiles.includes(file) && content.entryFor(file)) continue;
      const rel = path.relative(root, file).split(path.sep).join('/');
      const attrs = inspection.attrs.get(rel) ?? { filter: false };
      entries.set(file, {
        repoTop: root,
        mode: '100644',
        oid,
        worktreeAlso: wantsWorktreeCopy('head', inspection.status.get(rel), undefined, attrs.filter),
        ...(attrs.encoding !== undefined ? { encoding: attrs.encoding } : {}),
        filtered: attrs.filter,
      });
    }
    content.add(entries);
  };

  interface Job {
    targetPath: string;
    pathRoot: string;
    excludeRoot?: string;
    files: string[];
  }
  const jobs: Job[] = [];

  for (const targetPath of targetPaths) {
    const pathRoot = options.pathRoot ?? resolveContextRoot(targetPath);
    // A target that is not there is a target the run did not check. It used
    // to be skipped, so `check a.ts missing.ts` printed "No secrets found" and
    // exited 0 on the strength of one file out of two.
    const recordUnusableTarget = (reason: string): void => {
      options.unreadable?.push({ kind: 'read_error', file: targetPath, reason });
      options.bus?.add({
        code: 'file.read_error',
        severity: 'error',
        ctx: { file: targetPath, detail: reason },
      });
    };

    // A TRACKED symlink named on the command line (2.1): its blob, the link
    // text, is scanned like any blob, and the link is resolved once. A regular
    // file inside the repository is scanned from disk under the name given;
    // anything else is not followed, and the run says so without exiting 2,
    // because the blob was scanned. Directory scans skip links as before.
    const named = content.entryFor(path.resolve(targetPath));
    if (named?.mode === '120000') {
      const abs = path.resolve(targetPath);
      const resolution = resolveNamedLink(abs, named.repoTop);
      if (resolution.target !== undefined) {
        content.add(
          new Map([[abs, { ...named, worktreeAlso: true, diskPath: resolution.target, filtered: false, encoding: undefined }]]),
        );
      } else if (resolution.reason !== undefined) {
        const message = namedLinkWarning(targetPath, resolution.reason);
        if (verbose) emit(chalk.yellow(`Warning: ${message}`));
        options.bus?.add({
          code: 'symlink.not_followed',
          severity: 'warning',
          ctx: { file: targetPath, reason: resolution.reason, detail: message },
        });
      }
      jobs.push({ targetPath, pathRoot, files: [targetPath] });
      continue;
    }

    // A NAMED head-tree regular file whose working-tree entry is not a regular
    // file (review of audit 2026-10-18, N1): decided on lstat, before the stat
    // below, which follows a link and would treat a link to a directory as a
    // directory target and find nothing under it. The HEAD blob is scanned and
    // the disk entry is never read or followed, as for a directory target.
    if (options.pullRequest && named?.oid !== undefined && (named.mode === '100644' || named.mode === '100755')) {
      const abs = path.resolve(targetPath);
      let lst: fs.Stats | undefined;
      try {
        lst = await fs.promises.lstat(abs);
      } catch {
        lst = undefined;
      }
      if (lst !== undefined && !lst.isFile()) {
        content.add(new Map([[abs, { ...named, worktreeAlso: false }]]));
        warnDiskNotRegular(path.relative(process.cwd(), abs), diskEntryKind(lst), options, verbose ? emit : undefined);
        jobs.push({ targetPath, pathRoot, files: [targetPath] });
        continue;
      }
    }

    try {
      await fs.promises.access(targetPath);
    } catch {
      if (verbose) emit(`${chalk.red('❌ Error:')} ${chalk.white(`Path not found: ${targetPath}`)}`);
      recordUnusableTarget('path not found, so nothing under it was scanned');
      continue;
    }

    const stat = await fs.promises.stat(targetPath);
    let filesToScan: string[];
    // Per target, so the unreadable tracked files recorded below belong to the
    // directory just built and are never recorded a second time; merged into
    // the caller's object afterwards.
    // Always built, so a tracked file that cannot be examined is recorded as
    // unreadable even for a caller that does not ask for the report.
    const plainInfo = options.pullRequest ? undefined : newPlainFileSetInfo();

    if (stat.isFile()) {
      filesToScan = [targetPath];
    } else if (stat.isDirectory()) {
      planPullRequest();
      filesToScan = options.pullRequest
        ? getPullRequestFilesToScan(
            targetPath,
            options.pullRequest.headTreeFiles,
            options.configIgnorePatterns ?? [],
            options.pullRequest.skipped,
          )
        : await getFilesToScanAsync(
            targetPath,
            verbose,
            options.bus,
            options.configIgnorePatterns ?? [],
            options.skips,
            plainInfo,
            verbose ? emit : undefined,
          );
    } else {
      if (verbose) emit(`${chalk.red('❌ Error:')} ${chalk.white(`Invalid path: ${targetPath}`)}`);
      recordUnusableTarget('not a regular file or directory, so nothing was scanned');
      continue;
    }
    // Tracked files the pull-request file set could not examine on disk are
    // files the run did not check: record them so the run exits 2. Only for a
    // directory target: that is the only one getPullRequestFilesToScan just
    // filled the list for, so a file target after a directory must not record
    // the directory's entries a second time.
    const prUnreadable = stat.isDirectory() ? [...(options.pullRequest?.skipped.unreadable ?? [])] : [];
    // A head-tree regular file whose working-tree entry is a symlink or a
    // directory (audit 2026-10-18, N1): a change after checkout, such as an
    // earlier CI step. The tree says it is a file and the blob says what it
    // holds, so the HEAD blob is scanned and the disk entry is never read or
    // followed. Without a blob to read, it is a file the run did not check.
    const prDiskNotRegular =
      stat.isDirectory() && options.pullRequest ? (options.pullRequest.skipped.diskNotRegular ?? []) : [];
    for (const d of prDiskNotRegular) {
      const entry = content.entryFor(d.file);
      const display = path.relative(process.cwd(), d.file);
      if (entry?.oid !== undefined) {
        content.add(new Map([[d.file, { ...entry, worktreeAlso: false }]]));
        filesToScan.push(d.file);
        if (d.nestedVendored) options.pullRequest?.skipped.nestedVendored?.push(d.file);
        warnDiskNotRegular(display, d.kind, options, verbose ? emit : undefined);
      } else {
        prUnreadable.push({
          file: d.file,
          reason:
            `the head tree records a regular file, but the working-tree entry is ${DISK_KIND_LABEL[d.kind]}, ` +
            'not a regular file, and no head blob was available to read instead',
        });
      }
    }
    if (plainInfo && options.plainFileSet) mergePlainFileSetInfo(options.plainFileSet, plainInfo);
    if (plainInfo && stat.isDirectory()) content.add(plainInfo.blobs);
    for (const u of [...prUnreadable, ...(plainInfo?.unreadable ?? [])]) {
      const exclude = excludePatternFor(u.file, targetPath);
      const display = path.relative(process.cwd(), u.file);
      options.unreadable?.push({
        kind: 'read_error',
        file: display,
        reason: u.reason,
        ...(exclude ? { exclude } : {}),
      });
      options.bus?.add({
        code: 'file.read_error',
        severity: 'error',
        ctx: { file: display, detail: u.reason },
      });
    }
    // Ignore patterns are matched against the directory being walked, so that
    // is the root an exclude entry has to be written against. A file named on
    // the command line is never filtered by them: stop naming it instead.
    const excludeRoot = stat.isDirectory() ? targetPath : undefined;
    jobs.push({ targetPath, pathRoot, ...(excludeRoot ? { excludeRoot } : {}), files: filesToScan });
  }

  // Sizes and missing objects are known before any content moves: one
  // `cat-file --batch-check` per repository over every blob the run reads.
  // Every file: a binary candidate's blob is read too, for its head.
  content.prepare(jobs.flatMap(j => j.files.map(f => path.resolve(f))));

  try {
  for (const { pathRoot, excludeRoot, files: filesToScan } of jobs) {
    // Scan each file with proper safeguards (parallel with concurrency limit)
    const scanFile = async (file: string): Promise<void> => {
      try {
        const r = await scanOneFile(
          scanner,
          file,
          path.relative(process.cwd(), file),
          excludeRoot ? excludePatternFor(file, excludeRoot) : undefined,
          pathRoot,
          content,
          options,
          maxSize,
          scanBudgetMs,
        );
        if (r) results.push(r);
      } catch (error) {
        // A git failure while reading tracked content is could-not-run.
        if (error instanceof GitError) throw error;
        const exclude = excludeRoot ? excludePatternFor(file, excludeRoot) : undefined;
        options.unreadable?.push({
          kind: 'read_error',
          file: path.relative(process.cwd(), file),
          reason: String(error),
          ...(exclude ? { exclude } : {}),
        });
        if (options.bus) {
          options.bus.add({
            code: 'file.read_error',
            severity: 'error',
            ctx: { file: path.relative(process.cwd(), file), detail: String(error) },
          });
        }
        if (verbose) {
          emit(`${chalk.red('❌ Error scanning file:')} ${chalk.white(path.relative(process.cwd(), file))}`);
          emit(chalk.gray(String(error)));
        }
        // Continue scanning other files
      }
    };

    // Process files in batches for parallel scanning
    for (let i = 0; i < filesToScan.length; i += concurrency) {
      const batch = filesToScan.slice(i, i + concurrency);
      await Promise.all(batch.map(scanFile));

      // Show progress for large scans
      if (progress && filesToScan.length > 10) {
        const percent = Math.round(((i + batch.length) / filesToScan.length) * 100);
        process.stderr.write(`\r${chalk.gray(`Scanning... ${percent}%`)}`);
      }
    }

    // End the progress line with a newline, so nothing written to stderr
    // after it lands on the same physical line (design 2026-10-17, 7).
    if (progress && filesToScan.length > 10) {
      process.stderr.write('\n');
    }
  }
  } finally {
    // Wait, bounded, for the readers' git processes to exit, so none outlives
    // the scan. Never rejects, so an earlier error and the exit code stand.
    await content.closeAndWait();
    if (options.content) options.content.headReadBytes += content.headReadBytes;
  }

  return results;
}

/** The binary rule with a synchronous head read, for the synchronous {@link scanFiles}. */
function confirmedBinarySync(file: string): boolean {
  const cand = binaryCandidate(file);
  if (!cand) return false;
  const fd = fs.openSync(file, 'r');
  try {
    const head = Buffer.alloc(SNIFF_BYTES);
    let got = 0;
    while (got < SNIFF_BYTES) {
      const n = fs.readSync(fd, head, got, SNIFF_BYTES - got, got);
      if (n === 0) break;
      got += n;
    }
    return confirmsBinary(cand.ext, head.subarray(0, got));
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Scan files with proper filtering and error handling (sync version for backwards compatibility)
 * This is the shared scanning logic used by both scan and check commands
 */
export function scanFiles(
  targetPaths: string[],
  scanner: SecretScanner,
  options: ScanOptions = {}
): ScanResult[] {
  const {
    verbose = false,
    maxSize = MAX_FILE_SIZE,
    skipBinary = true
  } = options;

  const results: ScanResult[] = [];

  for (const targetPath of targetPaths) {
    const pathRoot = options.pathRoot ?? resolveContextRoot(targetPath);
    if (!fs.existsSync(targetPath)) {
      if (verbose) {
        console.error(chalk.red('❌ Error:'), chalk.white(`Path not found: ${targetPath}`));
      }
      continue;
    }

    const stat = fs.statSync(targetPath);
    let filesToScan: string[];

    if (stat.isFile()) {
      filesToScan = [targetPath];
    } else if (stat.isDirectory()) {
      filesToScan = getFilesToScan(
        targetPath,
        verbose,
        options.bus,
        options.configIgnorePatterns ?? [],
      );
    } else {
      if (verbose) {
        console.error(chalk.red('❌ Error:'), chalk.white(`Invalid path: ${targetPath}`));
      }
      continue;
    }

    // Scan each file with proper safeguards
    for (const file of filesToScan) {
      try {
        // Skip a file only when its extension and its first bytes agree on a
        // binary format (design 2026-10-17, 4.6); anything else is scanned.
        if (skipBinary && confirmedBinarySync(file)) {
          if (options.skips) options.skips.binary++;
          continue;
        }

        // Check file size
        const fileStat = fs.statSync(file);
        // Above the limit scanTextFileSync throws, and the catch below records
        // the file as unscannable.
        if (options.stats) {
          options.stats.filesScanned += 1;
          options.stats.bytesScanned += fileStat.size;
        }

        const matches = scanTextFileSync(scanner, file, {
          maxFileBytes: maxSize,
          bus: options.bus,
          pathRoot,
        });
        if (matches.length > 0) {
          results.push({ file, matches });
        }
      } catch (error) {
        options.unreadable?.push({
          kind: 'read_error',
          file: path.relative(process.cwd(), file),
          reason: String(error),
        });
        if (options.bus) {
          options.bus.add({
            code: 'file.read_error',
            severity: 'error',
            ctx: { file: path.relative(process.cwd(), file), detail: String(error) },
          });
        }
        if (verbose) {
          console.error(
            chalk.red('❌ Error scanning file:'),
            chalk.white(path.relative(process.cwd(), file))
          );
          console.error(chalk.gray(String(error)));
        }
        // Continue scanning other files
      }
    }
  }

  return results;
}

/**
 * Display scan results with proper formatting.
 *
 * Output format: `<path>:<line>:<col>  <severity>  <type>  <redacted>`
 *
 * Why this layout:
 *   - Most modern terminals (iTerm2, Windows Terminal, VS Code, JetBrains)
 *     auto-link `path:line:col` so users can cmd/ctrl-click directly to the
 *     source -- no copy-paste, no greppable secret value needed.
 *   - Paths are relative to `base` for the same reason JSON/SARIF are: avoids
 *     leaking the developer's home dir / username when output is shared.
 *   - The redacted match value (`sk-a…(37c)`) is shown last and intentionally
 *     low-information.
 *
 * `base` defaults to `process.cwd()`. A `--staged` run passes the repository
 * root, because its findings can sit above the directory the hook ran from
 * and would otherwise print as absolute machine paths.
 *
 * `staged` is true only on a `--staged` run, the scan a pre-commit hook
 * makes: only there does the closing line speak of a commit. A plain scan
 * of a directory or a file involves no commit, so it says the scan failed
 * (audit 2026-12-09, item 4a).
 *
 * `testPathProviderKeys` is how many blocking provider-format findings sit in
 * test paths; above zero, {@link reviewedTestValueHint} is printed once.
 */
export function displayScanResults(
  results: ScanResult[],
  blocking?: number,
  base: string = process.cwd(),
  staged = false,
  testPathProviderKeys = 0,
): void {
  if (results.length === 0) {
    console.log(chalk.green.bold('✅ SUCCESS:'), chalk.white('No secrets found\n'));
    return;
  }

  const totalSecrets = results.reduce((sum, r) => sum + r.matches.length, 0);
  // `blocking` is how many findings sit at or above the `--fail-on` threshold.
  // When none do we still list everything, but the headline must not say
  // "BLOCKED" over a run that is about to exit 0.
  const willBlock = blocking === undefined || blocking > 0;

  // Grouping is presentation only (design 2026-10-17 data files, section 5):
  // the same pure function every formatter uses, on the same post-baseline
  // results. Each element below is printed only when it applies, so a run
  // with no demotion and no group prints exactly what 1.11.0 printed.
  const formed = formGroups(results);
  const counts = contentRunCounts(results, formed);
  const groupedClause =
    counts.match_groups > 0
      ? ` (${counts.grouped_matches} of them in ${counts.match_groups} group${counts.match_groups > 1 ? 's' : ''})`
      : '';

  if (willBlock) {
    console.log(
      chalk.red.bold('🚨 BLOCKED:'),
      chalk.white(`Found ${totalSecrets} secret${totalSecrets > 1 ? 's' : ''}${groupedClause}\n`),
    );
  } else {
    console.log(
      chalk.yellow.bold('⚠️  REPORT:'),
      chalk.white(`Found ${totalSecrets} finding${totalSecrets > 1 ? 's' : ''} below the fail threshold${groupedClause}\n`),
    );
  }

  results.forEach(({ file, matches, bothCopies }, fi) => {
    const relativePath = relativeForDisplay(file, base);
    const printed = new Set<MatchGroup>();

    matches.forEach((match, mi) => {
      const group = formed.memberOf[fi][mi];
      if (group !== undefined) {
        // One line in place of the members, at the group's first member.
        if (printed.has(group)) return;
        printed.add(group);
        const first = [...matches.keys()]
          .filter(i => formed.memberOf[fi][i] === group)
          .map(i => matches[i])
          .sort((a, b) => a.line - b.line || a.column - b.column)[0];
        console.log(findingLine(relativePath, first, bothCopies) + chalk.gray(groupPhrase(group)));
        return;
      }
      const reason = match.demotion ? chalk.gray(`  (${demotionText(match.demotion)})`) : '';
      console.log(findingLine(relativePath, match, bothCopies) + reason);
    });
  });

  console.log('');
  if (counts.demoted_matches > 0) {
    console.log(
      chalk.gray(
        `${counts.demoted_matches} finding(s) were demoted to low because they sit inside encoded media; --fail-on low blocks on them.`,
      ),
    );
  }
  if (counts.match_groups > 0) {
    console.log(chalk.gray(`Grouped findings show their first ${GROUP_LISTED} lines; --format json lists every match.`));
  }
  if (testPathProviderKeys > 0) console.log(chalk.gray(reviewedTestValueHint(testPathProviderKeys)));
  if (counts.demoted_matches > 0 || counts.match_groups > 0 || testPathProviderKeys > 0) console.log('');
  if (willBlock) {
    console.log(
      chalk.red.bold('❌ BLOCKED:'),
      chalk.white(
        staged
          ? 'Commit blocked -- remove secrets before pushing\n'
          : 'Scan failed -- remove the secrets listed above, then scan again\n',
      ),
    );
  }
}

/**
 * How to record a reviewed test value (issue 314). Fixed text and a count:
 * `<file>` is literal, so no path from the repository lands in a command a
 * reader copies. It names the baseline and not the inline directive, because a
 * directive a pull request adds is honoured on that pull request's own run and
 * a baseline it adds is not.
 */
function reviewedTestValueHint(count: number): string {
  return (
    `${count} blocking provider-key finding(s) in test paths. First confirm the value is not a live key; if it ever ` +
    'was one, rotate it instead of recording it. To record a reviewed test value, stage its file and run ' +
    'vault-guard baseline <file> --write --include-critical at the repository root: it accepts every blocking ' +
    `finding in that file into ${BASELINE_FILENAME}. A pull-request run reads that file from the base ref only.`
  );
}

/** One finding's line: `<icon> <path>:<line>:<col>  <severity>  <rule>  <masked>[copy label]`. */
function findingLine(relativePath: string, match: ScanResult['matches'][number], bothCopies: ScanResult['bothCopies']): string {
  const severityColor = getSeverityColor(match.severity);
  const emoji = getSeverityEmoji(match.severity);
  const location = `${relativePath}:${match.line}:${match.column + 1}`;
  const label = bothCopies ? copyLabel(match, bothCopies) : '';
  return `  ${emoji} ${chalk.cyan(location)}  ${severityColor(match.severity)}  ${chalk.white(match.type)}  ${chalk.gray(match.value)}${label}`;
}

/** What a group line adds after its first member (section 8.1). */
function groupPhrase(g: MatchGroup): string {
  const where =
    g.basis === 'column'
      ? `in column ${(g.column ?? 0) + 1} of this delimited file`
      : `on lines over ${LONG_LINE} characters`;
  const lines = g.first.map(f => String(f.line)).join(', ') + (g.members > g.first.length ? ', ...' : '');
  const demoted = g.demoted ? ', each demoted to low because it sits inside encoded media' : '';
  return (
    `  and ${g.members - 1} more ${where} ` +
    `(${g.members} matches, ${g.distinct_values} distinct value${g.distinct_values === 1 ? '' : 's'}; lines ${lines})${demoted}`
  );
}

/**
 * Which copy a finding came from, printed only for a file whose disk copy was
 * scanned as well as its blob (a clean tree prints exactly what it did).
 */
export function copyLabel(match: ScanResult['matches'][number], blobSide: 'index' | 'head'): string {
  if (match.source === 'worktree') {
    return blobSide === 'head' ? ' (working tree, not committed)' : ' (working tree, not in the index)';
  }
  if (match.source === 'head') return ' (head commit)';
  if (match.stage === 2) return ' (index, ours)';
  if (match.stage === 3) return ' (index, theirs)';
  return ' (index)';
}

/** Relative to `base` when inside it, absolute otherwise. Matches scan-output behaviour. */
function relativeForDisplay(file: string, base: string): string {
  // A path spelled with a leading `..` (a scan of a parent directory) is
  // judged where it points, so it can come out relative to the scan root.
  const abs = path.isAbsolute(file)
    ? file
    : climbsOut(file)
      ? path.resolve(process.cwd(), file)
      : null;
  if (abs === null) return file;
  const rel = path.relative(base, abs);
  if (climbsOut(rel) || path.isAbsolute(rel)) return file;
  return rel || '.';
}

function getSeverityColor(severity: string): (text: string) => string {
  switch (severity) {
    case 'critical':
      return chalk.red.bold;
    case 'high':
      return chalk.yellow;
    case 'medium':
      return chalk.blue;
    case 'low':
      return chalk.gray;
    default:
      return chalk.white;
  }
}

function getSeverityEmoji(severity: string): string {
  switch (severity) {
    case 'critical':
      return '🔴';
    case 'high':
      return '⚠️';
    case 'medium':
      return 'ℹ️';
    // Not a checkmark: every line here is a finding, and a green tick beside
    // one reads as "this file is clean".
    case 'low':
      return '🔵';
    default:
      return '•';
  }
}
