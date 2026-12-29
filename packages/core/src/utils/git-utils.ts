import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { GitError } from '../errors';
import { decodeTextBuffer } from './text-decode';
import { FileTooLargeError, MAX_SCAN_FILE_BYTES } from './scan-file';

/**
 * Repository config that must never be allowed to decide what vault-guard
 * sees, prepended to every git command this module runs.
 *
 * `diff.relative=false` is the load-bearing one. `diff.relative` is an
 * ordinary, user-settable repo config, and with it on git makes
 * `git diff --cached --name-only` both print paths relative to the process
 * cwd instead of the worktree root AND omit every staged path outside that
 * cwd. A pre-commit gate whose file list can be emptied by a line in
 * `.git/config` is not a gate, so the setting is overridden per invocation
 * rather than trusted.
 *
 * `core.quotePath=false` is belt-and-braces: every command below already
 * passes `-z` or reads a single blob, so git never applies path quoting as
 * things stand. Forcing it here means a future edit that drops `-z` cannot
 * silently reintroduce `"\303\251.env"`-style names that would then resolve
 * to a file that does not exist and be skipped.
 *
 * These are `-c key=value` arguments in the argv array, not a `git config`
 * write: nothing on the user's disk is modified.
 */
const FORCED_GIT_CONFIG = ['-c', 'diff.relative=false', '-c', 'core.quotePath=false'];

/**
 * Resolve symlinks in a directory path, falling back to the input when it
 * cannot be resolved. Git reports the physical worktree root, so a caller
 * that passes a symlinked path (`/var/folders/...` on macOS, where the real
 * directory is the same path under `/private`) would otherwise produce a bogus
 * `path.relative` against it.
 */
function canonicalDir(dir: string): string {
  try {
    return fs.realpathSync.native(dir);
  } catch {
    return dir;
  }
}

/**
 * Successful worktree-root lookups, keyed by the `cwd` asked about.
 *
 * `readGitIndexFile` needs the root for every staged file it reads, and a
 * pre-commit run can have hundreds; without this each one would spawn a
 * second git process on the latency-sensitive path. Only successes are
 * cached, so a failure is retried and still throws. A directory's worktree
 * root does not change under a running scan, and the key set is bounded by
 * the number of distinct directories a single process asks about (one, in
 * every current caller).
 */
const worktreeRootCache = new Map<string, string>();

/**
 * Absolute, symlink-resolved path of the worktree root containing `cwd`.
 *
 * Every path git reports for the index is relative to this directory, and
 * `git show :<path>` resolves its argument against it too, so it is the only
 * correct base for turning git's output into filesystem paths. Deriving it
 * from `cwd` instead (what this module used to do) is right only when the
 * caller happens to be standing at the root.
 *
 * Throws `GitError` rather than falling back to `cwd`: a wrong root silently
 * mis-resolves every staged path, which is exactly the failure this function
 * exists to prevent.
 */
export function getGitWorkTreeRoot(cwd: string = process.cwd(), env?: NodeJS.ProcessEnv): string {
  // Keyed by environment too: a plain run's clean lookup and a staged run's
  // inherited one may answer differently in the same process.
  const key = `${env === undefined ? 'inherited' : 'given'}\0${cwd}`;
  const cached = worktreeRootCache.get(key);
  if (cached !== undefined) return cached;
  const args = [...FORCED_GIT_CONFIG, 'rev-parse', '--show-toplevel'];
  let out: string;
  try {
    out = execFileSync('git', args, {
      cwd,
      ...(env !== undefined ? { env } : {}),
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    throw new GitError(
      `Failed to locate the git worktree root. Is this a git repository? (cwd: ${cwd})\n` +
        `Run 'git status' to verify.\nUnderlying error: ${String(err)}`,
      `git ${args.join(' ')}`,
      err,
    );
  }
  const root = out.trim();
  if (!root) {
    throw new GitError(
      `git reported no worktree root for ${cwd} (bare repository?).`,
      `git ${args.join(' ')}`,
      undefined,
    );
  }
  const resolved = canonicalDir(root);
  worktreeRootCache.set(key, resolved);
  return resolved;
}

/**
 * Exact argv passed to git when listing staged files, exported so the
 * safety-critical parts of it can be asserted directly.
 *
 * The `-c diff.relative=false` override is deliberately BELT AND BRACES with
 * running the command at the worktree root (see getGitStagedFilePaths):
 * either one alone makes git's output root-relative. That redundancy is
 * wanted in a published security gate, but redundant code that no test can
 * observe is code the next person deletes as dead weight -- so
 * `git-utils.test.ts` pins this argv, and removing the flag fails a test
 * even though behaviour would not change.
 */
export const STAGED_DIFF_ARGV: readonly string[] = [
  ...FORCED_GIT_CONFIG,
  'diff',
  '--cached',
  // `--raw --no-abbrev`, not `--name-only`: each record then carries the new
  // side's mode and full object id, so the blob is read by object id with no
  // second listing (design 2026-10-12, 2.3).
  '--raw',
  '--no-abbrev',
  '--diff-filter=ACMRT',
  // A staged submodule pointer bump is listed here as an ordinary path,
  // but its index entry is a gitlink (mode 160000) rather than a blob, so
  // there is no blob behind it to read. There is no content
  // behind a gitlink for this scanner to read, and treating one as an
  // unreadable file made every routine submodule bump block the commit
  // with a message about detected secrets. Dropping the entry is correct,
  // not a suppression: nothing about the pointer is scannable, and the
  // submodule's own contents are that repository's own gate to run.
  '--ignore-submodules=all',
  '-z',
];

/** One staged path, with the new side's mode and blob object id. */
export interface StagedEntry {
  /** Absolute path, resolved against the worktree root. */
  path: string;
  mode: string;
  oid: string;
}

/**
 * Parse `git diff --raw -z` output: `:<old mode> <new mode> <old id> <new id>
 * <status>` NUL `<path>` NUL, with a second path for a rename or copy (the
 * destination, which is what is staged).
 */
export function parseStagedRaw(out: string, root: string): StagedEntry[] {
  const parts = out.split('\0');
  const entries: StagedEntry[] = [];
  for (let i = 0; i < parts.length; ) {
    const meta = parts[i];
    if (!meta || !meta.startsWith(':')) {
      i++;
      continue;
    }
    const fields = meta.slice(1).split(' ');
    const status = fields[4] ?? '';
    const twoPaths = status.startsWith('R') || status.startsWith('C');
    const rel = twoPaths ? parts[i + 2] : parts[i + 1];
    i += twoPaths ? 3 : 2;
    if (rel === undefined || rel.length === 0) continue;
    entries.push({ path: path.resolve(root, rel), mode: fields[1], oid: fields[3] });
  }
  return entries;
}

/**
 * Return absolute paths of files staged for commit (cached index vs HEAD).
 *
 * Uses `--diff-filter=ACMRT` so deleted index entries are excluded, but
 * **does not** require the path to exist in the worktree. A staged add that
 * was later deleted from disk (`AD` in `git status`) still appears -- that
 * blob will be committed and must be scanned.
 *
 * Three independent things keep `diff.relative` from deciding what the gate
 * sees: the config is forced off in the argv, the command runs AT the
 * worktree root where the setting has nothing to make relative, and the
 * output is resolved against that root rather than against `cwd`. Any one of
 * the first two would do; both are here because this is a pre-commit gate on
 * a published package, and the failure mode is silent under-reporting rather
 * than an error anyone would notice.
 *
 * Throws `GitError` on git failure rather than returning an empty list.
 * Returning `[]` silently on git failure would produce a false "✅ nothing
 * staged" result in pre-commit, letting secrets through undetected.
 */
export function getGitStagedFilePaths(cwd: string = process.cwd()): string[] {
  return getGitStagedEntries(cwd).map(e => e.path);
}

/**
 * {@link getGitStagedFilePaths} with each path's staged mode and blob object
 * id. Runs with the INHERITED environment on purpose: in a `git commit -a`
 * hook `GIT_INDEX_FILE` names the index that will be committed, and in a
 * repository reached only through `GIT_DIR` that is the only way to it.
 */
export function getGitStagedEntries(cwd: string = process.cwd()): StagedEntry[] {
  const root = getGitWorkTreeRoot(cwd);
  const args = [...STAGED_DIFF_ARGV];
  let out: string;
  try {
    out = execFileSync('git', args, {
      cwd: root,
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 512 * 1024 * 1024,
    });
  } catch (err) {
    throw new GitError(
      `Failed to list staged files -- is this a git repository? (cwd: ${cwd})\n` +
        `Run 'git status' to verify.\nUnderlying error: ${String(err)}`,
      `git ${args.join(' ')}`,
      err,
    );
  }
  // `-z` gives NUL-separated, unquoted, verbatim paths, so entries are used
  // exactly as git produced them. Trimming here would corrupt the legal (if
  // unusual) filename with leading or trailing whitespace into a path that
  // does not exist.
  return parseStagedRaw(out, root);
}

/**
 * Parse a single stage-0 blob object id out of `git ls-files -s -z` output for
 * an exact repo-relative path.
 *
 * Each `-z` record is `<mode> SP <object> SP <stage> TAB <path>` with a NUL
 * terminator. The path is matched EXACTLY (not by prefix) so a pathspec that
 * happened to match more than the intended file cannot return a neighbour's
 * blob, and only stage 0 (the ordinary staged entry) is accepted: stages 1-3
 * exist only during an unresolved merge, which `git show :<path>` could not
 * read either.
 */
function parseStagedBlobId(lsFilesOutput: string, rootRelative: string): string | undefined {
  for (const record of lsFilesOutput.split('\0')) {
    if (!record) continue;
    const tab = record.indexOf('\t');
    if (tab === -1) continue;
    const meta = record.slice(0, tab);
    const recordPath = record.slice(tab + 1);
    if (recordPath !== rootRelative) continue;
    const parts = meta.split(' ');
    // <mode> <object> <stage>
    if (parts.length !== 3) continue;
    if (parts[2] !== '0') continue;
    return parts[1];
  }
  return undefined;
}

/**
 * Read a staged blob from the index, not the worktree.
 *
 * `filePath` may be absolute or relative to `cwd`, and may use OS separators.
 * It is re-expressed relative to the worktree root before it reaches git,
 * because the index is keyed on root-relative paths. Handing it a path
 * relative to a subdirectory is what produced "fatal: path
 * 'pkg/deep/staged.ts' is in the index, but not 'staged.ts'" and, one silent
 * downgrade later, a clean bill of health over a real staged credential.
 *
 * The blob is resolved in two steps -- `git ls-files -s -- <path>` for the
 * object id, then `git cat-file blob <id>` for the content -- rather than the
 * single `git show :<path>` this used to run. `git show`'s `:<path>` revision
 * syntax also accepts the `:<stage>:<path>` form, so a staged file whose
 * repo-relative path begins `0:`, `1:`, `2:` or `3:` is parsed as a STAGE
 * reference to a different, shorter path. Staged beside a clean file of that
 * shorter name, the crafted file's own content is never read: `git show`
 * returns the clean neighbour while the finding is recorded against the
 * crafted name, so a real staged secret sails through under a clean result.
 *
 * `git ls-files -- <path>` never routes the path through git's revision
 * parser -- it is a pathspec after `--`, and the exact-path match in
 * {@link parseStagedBlobId} discards anything the pathspec over-matched -- and
 * `git cat-file blob <id>` then reads the immutable object id, so no
 * attacker-controlled path text can steer which blob is read. This is chosen
 * over merely prefixing the path with `./` (which also defeats the stage-ref
 * parse) because it keeps the path out of the revision grammar entirely rather
 * than relying on one more corner of that grammar behaving as expected.
 */
export function readGitIndexFile(cwd: string, filePath: string): string {
  // Bytes, then decoded with the shared BOM sniff: a staged UTF-16 blob must
  // reach the scanner as text, not as garbage with a NUL between characters.
  return decodeTextBuffer(readGitIndexBytes(cwd, filePath));
}

/**
 * The raw bytes of a staged blob, resolved exactly as {@link readGitIndexFile}
 * does. A `--staged` run takes a baseline entry's file digest over these, the
 * bytes that were scanned, never over the working tree.
 */
export function readGitIndexBytes(cwd: string, filePath: string): Buffer {
  const root = getGitWorkTreeRoot(cwd);
  const abs = path.resolve(canonicalDir(cwd), filePath);
  const rootRelative = path.relative(root, abs).split(path.sep).join('/');

  const lsArgs = [...FORCED_GIT_CONFIG, 'ls-files', '-s', '-z', '--', rootRelative];
  let lsOut: string;
  try {
    lsOut = execFileSync('git', lsArgs, {
      cwd: root,
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: MAX_SCAN_FILE_BYTES,
    });
  } catch (err) {
    throw new GitError(
      `Failed to resolve staged blob id for ${rootRelative}\nUnderlying error: ${String(err)}`,
      `git ${lsArgs.join(' ')}`,
      err,
    );
  }

  const blobId = parseStagedBlobId(lsOut, rootRelative);
  if (blobId === undefined) {
    throw new GitError(
      `No staged (stage 0) blob found for ${rootRelative}`,
      `git ${lsArgs.join(' ')}`,
      undefined,
    );
  }

  const catArgs = [...FORCED_GIT_CONFIG, 'cat-file', 'blob', blobId];
  try {
    return execFileSync('git', catArgs, {
      cwd: root,
      stdio: ['ignore', 'pipe', 'pipe'],
      // The raw blob size, the same limit directory mode applies to bytes on
      // disk: git's output exceeding it fails the read with ENOBUFS, which
      // the catch below turns into FileTooLargeError.
      maxBuffer: MAX_SCAN_FILE_BYTES,
    });
  } catch (err) {
    // Output over maxBuffer means the blob is over the limit. Thrown as the same
    // FileTooLargeError a file on disk produces, so the caller reports it with
    // the same wording and exclude rather than as a raw buffer error.
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOBUFS') {
      throw new FileTooLargeError(stagedBlobSize(root, blobId), MAX_SCAN_FILE_BYTES);
    }
    throw new GitError(
      `Failed to read staged blob for ${rootRelative}\nUnderlying error: ${String(err)}`,
      `git ${catArgs.join(' ')}`,
      err,
    );
  }
}

/**
 * Size in bytes of a blob, for the too-large message. Falls back to one byte
 * over the limit when git cannot say, which is still true: the read already
 * overflowed it.
 */
function stagedBlobSize(root: string, blobId: string): number {
  try {
    const out = execFileSync('git', [...FORCED_GIT_CONFIG, 'cat-file', '-s', blobId], {
      cwd: root,
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const n = Number.parseInt(out.trim(), 10);
    return Number.isFinite(n) ? n : MAX_SCAN_FILE_BYTES + 1;
  } catch {
    return MAX_SCAN_FILE_BYTES + 1;
  }
}

/** True when `cwd` is inside a work tree with a `.git` directory or file. */
export function isInsideGitWorkTree(cwd: string = process.cwd()): boolean {
  try {
    execFileSync('git', [...FORCED_GIT_CONFIG, 'rev-parse', '--is-inside-work-tree'], {
      cwd,
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return true;
  } catch {
    return false;
  }
}
