import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { createHash } from 'crypto';

import { fileDigestV2 } from '@vaultcompass/vault-guard-core';

import { baselineCommand } from '../../commands/baseline';
import { scanCommand } from '../../commands/scan';

/**
 * The baseline reader's `entries` list (design 2026-10-11, section 3).
 *
 * Entries here are built from the scan's own JSON output (content_fingerprint,
 * severity) rather than by the writer, so these tests pin the reader alone.
 * Every case that matters for pull requests runs twice: in plain mode, and
 * under --trust-base with the baseline committed on the base, because the
 * base-ref load is a separate code path.
 */

const KEY_A = ['sk-ant-', 'api03-', 'Kq7mZr2xVb9nTd4wHs6yLc3p', 'Jf8gRu5eNa1vBt0iOy7kPd2s', 'Xw4hEj6uCi3q'].join('');
// Same length as KEY_A, different value.
const KEY_B = ['sk-ant-', 'api03-', 'Kq7mZr2xVb9nTd4wHs6yLc3p', 'Jf8gRu5eNa1vBt0iOy7kPd2s', 'Xw4hEj6uCi3r'].join('');
const KEY_C = ['sk-ant-', 'api03-', 'Pz3nQw8eRt5yUi1oPa9sDf2g', 'Hj7kLz4xCv6bNm0qWe3rTy8u', 'Io5pAs1dFg9h'].join('');

const PEM = [
  ['-----BEGIN RSA PRIV', 'ATE KEY-----'].join(''),
  'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCx32kL3AXuPTjn',
  'Zq8mW2xRb7nTd4vHs6yLc3pJf8gRu5eNa1vBt0iOy7kPd2sXw4hEj6uCi3qAbCd',
  ['-----END RSA PRIV', 'ATE KEY-----'].join(''),
  '',
].join('\n');

interface Captured {
  code: number;
  stdout: string;
  err: string;
}

async function capture(fn: () => Promise<number>): Promise<Captured> {
  const errs: string[] = [];
  const outs: string[] = [];
  const origLog = console.log;
  const origErr = console.error;
  const origOut = process.stdout.write;
  const origErrW = process.stderr.write;
  console.log = (): boolean => true;
  console.error = (...a: unknown[]): boolean => {
    errs.push(a.map(String).join(' '));
    return true;
  };
  process.stdout.write = ((s: string | Uint8Array): boolean => {
    outs.push(String(s));
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((): boolean => true) as typeof process.stderr.write;
  let code: number;
  try {
    code = await fn();
  } finally {
    console.log = origLog;
    console.error = origErr;
    process.stdout.write = origOut;
    process.stderr.write = origErrW;
  }
  return { code, stdout: outs.join(''), err: errs.join('\n') };
}

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'] });
}

interface JsonMatch {
  type: string;
  severity: string;
  line: number;
  fingerprint: string;
  content_fingerprint?: string;
}
interface JsonDoc {
  run: Record<string, number | string | undefined>;
  results: Array<{ file: string; matches: JsonMatch[] }>;
  diagnostics?: Array<{ code: string; ctx: Record<string, unknown> }>;
}

describe('baseline entries', () => {
  const originalCwd = process.cwd();
  let dir: string;

  function write(rel: string, text: string): void {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, text);
  }

  function commit(message: string): void {
    git(dir, ['add', '-A', '-f']);
    git(dir, ['commit', '-q', '-m', message]);
  }

  async function scanJson(trustBase?: string): Promise<{ code: number; doc: JsonDoc }> {
    const r = await capture(() => scanCommand('.', 'json', false, undefined, trustBase));
    return { code: r.code, doc: JSON.parse(r.stdout) as JsonDoc };
  }

  /** One content entry per value-bearing match, count 1, at the match's own severity. */
  function entriesFrom(doc: JsonDoc, filter: (m: JsonMatch) => boolean = () => true): unknown[] {
    return doc.results.flatMap(r =>
      r.matches.filter(filter).map(m => ({
        fingerprint: m.content_fingerprint,
        rule: m.type,
        file: r.file,
        line: m.line,
        severity: m.severity,
        count: 1,
      })),
    );
  }

  function writeBaseline(doc: unknown): void {
    write('.vault-guard.baseline.json', JSON.stringify(doc, null, 2));
  }

  beforeEach(() => {
    dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'vg-baseline-entries-')));
    git(dir, ['init', '-q', '-b', 'main']);
    git(dir, ['config', 'user.email', 'test@example.invalid']);
    git(dir, ['config', 'user.name', 'Test']);
    git(dir, ['config', 'commit.gpgsign', 'false']);
    process.chdir(dir);
  });

  afterEach(() => {
    process.chdir(originalCwd);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  describe('T12: a content entry follows the value, not the line', () => {
    async function seed(): Promise<void> {
      write('src/a.ts', `export const k = "${KEY_A}";\n`);
      const { doc } = await scanJson();
      writeBaseline({ version: 1, fingerprints: [], entries: entriesFrom(doc) });
      commit('base with baseline');
      git(dir, ['branch', 'base-snapshot']);
    }

    it('plain: three lines inserted above keep it suppressed', async () => {
      await seed();
      write('src/a.ts', `// one\n// two\n// three\nexport const k = "${KEY_A}";\n`);
      const { code, doc } = await scanJson();
      expect(code).toBe(0);
      expect(doc.run.baseline_suppressed).toBe(1);
    });

    it('plain: a different value of the same length at the same position blocks', async () => {
      await seed();
      write('src/a.ts', `export const k = "${KEY_B}";\n`);
      const { code } = await scanJson();
      expect(code).toBe(1);
    });

    it('--trust-base: lines inserted above keep it suppressed by the base baseline', async () => {
      await seed();
      write('src/a.ts', `// one\n// two\n// three\nexport const k = "${KEY_A}";\n`);
      commit('head moves the line');
      const { code, doc } = await scanJson('base-snapshot');
      expect(code).toBe(0);
      expect(doc.run.baseline_suppressed).toBe(1);
      expect(doc.run.baseline_entries).toBe(1);
    });

    it('--trust-base: a different value at the same position blocks', async () => {
      await seed();
      write('src/a.ts', `export const k = "${KEY_B}";\n`);
      commit('head swaps the value');
      const { code } = await scanJson('base-snapshot');
      expect(code).toBe(1);
    });
  });

  it('T13: a duplicated baselined line: one suppressed, one blocking', async () => {
    write('src/a.ts', `export const k = "${KEY_A}";\n`);
    const { doc: before } = await scanJson();
    writeBaseline({ version: 1, fingerprints: [], entries: entriesFrom(before) });
    write('src/a.ts', `export const k = "${KEY_A}";\nexport const k2 = "${KEY_A}";\n`);
    const { code, doc } = await scanJson();
    expect(code).toBe(1);
    expect(doc.run.blocking_matches).toBe(1);
    expect(doc.run.baseline_suppressed).toBe(1);
  });

  describe('T14: entries, when present, are the only list', () => {
    async function seed(): Promise<{ posA: string; posC: string; entriesC: unknown[] }> {
      write('src/a.ts', `export const a = "${KEY_A}";\nexport const c = "${KEY_C}";\n`);
      const { doc } = await scanJson();
      const ms = doc.results[0].matches;
      const a = ms.find(m => m.line === 1) as JsonMatch;
      const c = ms.find(m => m.line === 2) as JsonMatch;
      return {
        posA: a.fingerprint,
        posC: c.fingerprint,
        entriesC: entriesFrom(doc, m => m.line === 2),
      };
    }

    it('plain: a finding in fingerprints but not in entries blocks', async () => {
      const { posA, posC, entriesC } = await seed();
      writeBaseline({ version: 1, fingerprints: [posA, posC], entries: entriesC });
      const { code, doc } = await scanJson();
      expect(code).toBe(1);
      expect(doc.run.blocking_matches).toBe(1);
      expect(doc.run.baseline_suppressed).toBe(1);
    });

    it('plain: a positional-only file still suppresses', async () => {
      const { posA, posC } = await seed();
      writeBaseline({ version: 1, fingerprints: [posA, posC] });
      const { code, doc } = await scanJson();
      expect(code).toBe(0);
      expect(doc.run.baseline_suppressed).toBe(2);
      expect(doc.run.baseline_entries).toBe(0);
    });

    it('--trust-base: a finding in fingerprints but not in entries blocks', async () => {
      const { posA, posC, entriesC } = await seed();
      writeBaseline({ version: 1, fingerprints: [posA, posC], entries: entriesC });
      commit('base');
      git(dir, ['branch', 'base-snapshot']);
      write('README.md', 'head change\n');
      commit('head');
      const { code, doc } = await scanJson('base-snapshot');
      expect(code).toBe(1);
      expect(doc.run.blocking_matches).toBe(1);
    });

    it('--trust-base: a positional-only file on the base still suppresses', async () => {
      const { posA, posC } = await seed();
      writeBaseline({ version: 1, fingerprints: [posA, posC] });
      commit('base');
      git(dir, ['branch', 'base-snapshot']);
      write('README.md', 'head change\n');
      commit('head');
      const { code } = await scanJson('base-snapshot');
      expect(code).toBe(0);
    });
  });

  it('T15: an entry accepted at medium does not hide a finding now raised to high', async () => {
    write('.vault-guard.json', JSON.stringify({ severity_overrides: { anthropic: 'high' } }));
    write('src/a.ts', `export const k = "${KEY_A}";\n`);
    const { doc } = await scanJson();
    const entries = (entriesFrom(doc) as Array<Record<string, unknown>>).map(e => ({
      ...e,
      severity: 'medium',
    }));
    writeBaseline({ version: 1, fingerprints: [], entries });
    const { code, doc: after } = await scanJson();
    expect(code).toBe(1);
    expect(after.run.baseline_suppressed ?? 0).toBe(0);
  });

  describe('T21: a malformed entries list suppresses nothing, and says so', () => {
    it('T21a: entries that is not an array never falls back to fingerprints', async () => {
      write('src/a.ts', `export const k = "${KEY_A}";\n`);
      const { doc } = await scanJson();
      const pos = doc.results[0].matches[0].fingerprint;
      writeBaseline({ version: 1, fingerprints: [pos], entries: 'oops' });
      const { code, doc: after } = await scanJson();
      expect(code).toBe(1);
      expect(after.diagnostics?.some(d => d.code === 'baseline.invalid')).toBe(true);
    });

    it('T21b: an entry with an unknown severity suppresses nothing while its sibling works', async () => {
      // Both findings low and the gate at low, so an unknown severity read as
      // "low" would suppress the first one.
      write(
        '.vault-guard.json',
        JSON.stringify({ fail_on: 'low', severity_overrides: { anthropic: 'low' } }),
      );
      write('src/a.ts', `export const a = "${KEY_A}";\nexport const c = "${KEY_C}";\n`);
      const { doc } = await scanJson();
      const entries = (entriesFrom(doc) as Array<Record<string, unknown>>).map(e =>
        e.line === 1 ? { ...e, severity: 'urgent' } : e,
      );
      writeBaseline({ version: 1, fingerprints: [], entries });
      const { code, doc: after } = await scanJson();
      expect(code).toBe(1);
      expect(after.run.blocking_matches).toBe(1);
      expect(after.run.baseline_suppressed).toBe(1);
      const invalid = after.diagnostics?.filter(d => d.code === 'baseline.invalid') ?? [];
      expect(invalid.length).toBeGreaterThan(0);
      expect(JSON.stringify(invalid)).toContain('urgent');
    });

    it('a header-only entry without file_digest suppresses nothing', async () => {
      write('keys/id.pem', PEM);
      const { doc } = await scanJson();
      const pem = doc.results[0].matches.find(m => m.type === 'ssh-private-key') as JsonMatch;
      expect(pem.content_fingerprint).toBeUndefined();
      // The entry carries the right positional key but no file digest, which
      // would match if the reader picked the kind from the entry's shape.
      writeBaseline({
        version: 1,
        fingerprints: [],
        entries: [
          { fingerprint: pem.fingerprint, rule: 'ssh-private-key', file: 'keys/id.pem', line: 1, severity: 'critical', count: 1 },
        ],
      });
      const { code, doc: after } = await scanJson();
      expect(code).toBe(1);
      expect(after.run.baseline_suppressed ?? 0).toBe(0);
    });
  });
  describe('a baseline written before vg-fp-v3 still matches throughout 1.15.x', () => {
    const sha = (t: string): string => createHash('sha256').update(t, 'utf8').digest('hex');
    // The key 1.13.x wrote for KEY_A in src/a.ts: sha256 of tag, path, rule and sha256(value).
    const v2Key = (): string => sha(`vg-fp-v2\0src/a.ts\0anthropic\0${sha(KEY_A)}`);

    async function captureLog(fn: () => Promise<number>): Promise<{ code: number; log: string }> {
      // capture() mutes console.log, so record it from inside the callback.
      const logs: string[] = [];
      const r = await capture(() => {
        console.log = (...a: unknown[]): void => {
          logs.push(a.map(String).join(' '));
        };
        return fn();
      });
      return { code: r.code, log: logs.join('\n') };
    }

    async function seedV2(): Promise<void> {
      write('src/a.ts', `export const k = "${KEY_A}";\n`);
      const { doc } = await scanJson();
      const m = doc.results[0].matches[0];
      expect(m.type).toBe('anthropic');
      expect(m.content_fingerprint).not.toBe(v2Key());
      writeBaseline({
        version: 1,
        fingerprints: [],
        entries: [{ fingerprint: v2Key(), rule: 'anthropic', file: 'src/a.ts', line: 1, severity: m.severity, count: 1 }],
      });
      commit('base with a v2 baseline');
    }

    it('a v2 entry suppresses the finding and raises baseline.outdated naming the command', async () => {
      await seedV2();
      const { code, doc } = await scanJson();
      expect(code).toBe(0);
      expect(doc.run.baseline_suppressed).toBe(1);
      const d = doc.diagnostics?.find(x => x.code === 'baseline.outdated');
      expect(d).toBeDefined();
      expect(d?.ctx.matches).toBe(1);
      expect(d?.ctx.legacy_format).toBe('vg-fp-v2');
      expect(String(d?.ctx.detail)).toContain('vault-guard baseline --write');
    });

    it('text mode says the baseline is outdated', async () => {
      await seedV2();
      const r = await captureLog(() => scanCommand('.', 'text'));
      expect(r.code).toBe(0);
      expect(r.log).toContain('Baseline outdated: 1 of those matched an entry in the old vg-fp-v2 format.');
      expect(r.log).toContain('vault-guard baseline --write');
    });

    it('a v3 baseline raises no notice', async () => {
      write('src/a.ts', `export const k = "${KEY_A}";\n`);
      const { doc: before } = await scanJson();
      writeBaseline({ version: 1, fingerprints: [], entries: entriesFrom(before) });
      const { code, doc } = await scanJson();
      expect(code).toBe(0);
      expect(doc.run.baseline_suppressed).toBe(1);
      expect(doc.diagnostics?.some(x => x.code === 'baseline.outdated') ?? false).toBe(false);
    });

    it('a scoped --write refuses while v2 entries sit outside its path, then works after a full write', async () => {
      await seedV2();
      write('other/b.ts', `export const k = "${KEY_C}";\n`);
      commit('a second finding elsewhere');
      const before = fs.readFileSync(path.join(dir, '.vault-guard.baseline.json'), 'utf-8');
      const refused = await capture(() => baselineCommand('other', { write: true, includeCritical: true }));
      expect(refused.code).toBe(2);
      expect(refused.err).toContain('would keep entries outside that path in the old vg-fp-v2 format');
      expect(refused.err).toContain('vault-guard baseline --write');
      expect(fs.readFileSync(path.join(dir, '.vault-guard.baseline.json'), 'utf-8')).toBe(before);

      // A full write converts the file and marks it; a scoped write is then allowed.
      expect((await capture(() => baselineCommand('.', { write: true, includeCritical: true }))).code).toBe(0);
      const full = JSON.parse(fs.readFileSync(path.join(dir, '.vault-guard.baseline.json'), 'utf-8')) as {
        content_fingerprint_format?: string;
        entries: Array<{ fingerprint: string }>;
      };
      expect(full.content_fingerprint_format).toBe('vg-fp-v3');
      expect(full.entries.map(e => e.fingerprint)).not.toContain(v2Key());
      expect((await capture(() => baselineCommand('other', { write: true, includeCritical: true }))).code).toBe(0);
      const scoped = fs.readFileSync(path.join(dir, '.vault-guard.baseline.json'), 'utf-8');
      expect(scoped).not.toContain(v2Key());
      expect(JSON.parse(scoped).entries).toHaveLength(2);
    });

    it('baseline --write converts the v2 entry to v3 and writes no v2 key', async () => {
      await seedV2();
      const r = await captureLog(() => baselineCommand('.', { write: true, includeCritical: true }));
      expect(r.code).toBe(0);
      expect(r.log).toContain('kept 0, added 0, dropped 0 (no longer found), converted 1');
      const written = JSON.parse(fs.readFileSync(path.join(dir, '.vault-guard.baseline.json'), 'utf-8')) as {
        entries: Array<{ fingerprint: string }>;
      };
      const { doc } = await scanJson();
      expect(written.entries.map(e => e.fingerprint)).toEqual([
        // The finding is suppressed now, so read its key from a run without the baseline.
        expect.any(String),
      ]);
      expect(written.entries[0].fingerprint).not.toBe(v2Key());
      expect(JSON.stringify(written)).not.toContain(sha(KEY_A));
      expect(doc.run.baseline_suppressed).toBe(1);
      expect(doc.diagnostics?.some(x => x.code === 'baseline.outdated') ?? false).toBe(false);
    });
  });

  /**
   * Audit 2026-12-08, M2. A rule that matches only a marker (every
   * extra_patterns rule) gets no content key; its entry is bound to the whole
   * file by `file_digest`. That was a plain SHA-256 of the file, which for a
   * one-line env file lets the value be guessed at hash speed from a committed
   * baseline. It is vg-fd-v2 now (scrypt), the old form is honoured, like a
   * vg-fp-v2 key, throughout 1.15.x and dropped no earlier than 1.16.0, and
   * is never written.
   */
  describe('a header-only entry binds the file with a slow digest (vg-fd-v2)', () => {
    // A made-up internal password of the low-entropy kind, in a one-line file.
    const ENV_LINE = ['CORP_DB_PASS', 'tulip-harbor-42'].join('=');
    const ENV_FILE = `${ENV_LINE}\n`;
    const CONFIG = JSON.stringify({
      // The character class keeps the rule from matching its own text in this config file.
      extra_patterns: [{ id: 'corp-db-pass', regex: 'CORP_DB_PASS=[a-z0-9-]+', severity: 'high' }],
    });
    const plainSha = (text: string): string => createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
    const baselineText = (): string => fs.readFileSync(path.join(dir, '.vault-guard.baseline.json'), 'utf-8');

    interface WrittenDoc {
      content_fingerprint_format?: string;
      file_digest_format?: string;
      entries: Array<{ fingerprint: string; rule: string; file: string; file_digest?: string }>;
    }

    async function captureLog(fn: () => Promise<number>): Promise<{ code: number; log: string; err: string }> {
      const logs: string[] = [];
      const r = await capture(() => {
        console.log = (...a: unknown[]): void => {
          logs.push(a.map(String).join(' '));
        };
        return fn();
      });
      return { code: r.code, log: logs.join('\n'), err: r.err };
    }

    /** The repository with the rule and the one-line file committed, and no baseline. */
    function seedFile(): void {
      write('.vault-guard.json', CONFIG);
      write('staging.env', ENV_FILE);
      commit('a one-line env file and the rule that flags it');
    }

    /** The entry 1.14.0 wrote for it: the positional key and the plain SHA-256 of the file. */
    async function oldEntry(): Promise<Record<string, unknown>> {
      const { code, doc } = await scanJson();
      expect(code).toBe(1);
      const m = doc.results.find(r => r.file === 'staging.env')?.matches.find(x => x.type === 'corp-db-pass') as JsonMatch;
      expect(m.content_fingerprint).toBeUndefined();
      return {
        fingerprint: m.fingerprint,
        rule: 'corp-db-pass',
        file: 'staging.env',
        line: 1,
        severity: 'high',
        count: 1,
        file_digest: plainSha(ENV_FILE),
      };
    }

    /** A baseline as 1.14.0 wrote it: marked vg-fp-v3, holding the plain file digest. */
    async function seedOldBaseline(): Promise<void> {
      seedFile();
      writeBaseline({ version: 1, content_fingerprint_format: 'vg-fp-v3', fingerprints: [], entries: [await oldEntry()] });
      commit('a baseline in the 1.14.0 form');
    }

    it('baseline --write writes the slow form, never the SHA-256 of the file, and the next scan matches it', async () => {
      seedFile();
      expect((await capture(() => baselineCommand('.', { write: true, includeCritical: true }))).code).toBe(0);
      const doc = JSON.parse(baselineText()) as WrittenDoc;
      const entry = doc.entries.find(e => e.rule === 'corp-db-pass');
      expect(entry?.file_digest).toBe(fileDigestV2('staging.env', Buffer.from(ENV_FILE, 'utf8')));
      expect(entry?.file_digest).not.toBe(plainSha(ENV_FILE));
      expect(doc.file_digest_format).toBe('vg-fd-v2');
      expect(doc.content_fingerprint_format).toBe('vg-fp-v3');
      // Nothing fast-hashed over the file or the line is anywhere in the baseline.
      for (const fast of [plainSha(ENV_FILE), plainSha(ENV_LINE)]) expect(baselineText()).not.toContain(fast);

      const { code, doc: after } = await scanJson();
      expect(code).toBe(0);
      expect(after.run.baseline_suppressed).toBe(1);
      expect(after.diagnostics?.some(x => x.code === 'baseline.outdated') ?? false).toBe(false);
    });

    it('an entry holding the old plain digest still suppresses, and raises baseline.outdated naming the command', async () => {
      await seedOldBaseline();
      const { code, doc } = await scanJson();
      expect(code).toBe(0);
      expect(doc.run.baseline_suppressed).toBe(1);
      const d = doc.diagnostics?.find(x => x.code === 'baseline.outdated');
      expect(d).toBeDefined();
      expect(d?.ctx.matches).toBe(1);
      expect(d?.ctx.file_digest_matches).toBe(1);
      expect(d?.ctx.legacy_format).toBe('sha256 file_digest');
      expect(String(d?.ctx.detail)).toContain('vault-guard baseline --write');

      const text = await captureLog(() => scanCommand('.', 'text'));
      expect(text.code).toBe(0);
      expect(text.log).toContain('Baseline outdated: 1 of those matched an entry in the old plain SHA-256 file_digest format.');
      expect(text.log).toContain('vault-guard baseline --write');
    });

    it('the old digest stops matching when the file changes', async () => {
      await seedOldBaseline();
      write('staging.env', `${['CORP_DB_PASS', 'tulip-harbor-43'].join('=')}\n`);
      commit('a new value behind the same marker');
      const { code, doc } = await scanJson();
      expect(code).toBe(1);
      expect(doc.run.baseline_suppressed ?? 0).toBe(0);
    });

    it('baseline --write converts the old digest, reports it as converted, and does not write it again', async () => {
      await seedOldBaseline();
      expect(baselineText()).toContain(plainSha(ENV_FILE));
      const r = await captureLog(() => baselineCommand('.', { write: true, includeCritical: true }));
      expect(r.code).toBe(0);
      expect(r.log).toContain('kept 0, added 0, dropped 0 (no longer found), converted 1');
      expect(baselineText()).not.toContain(plainSha(ENV_FILE));
      const doc = JSON.parse(baselineText()) as WrittenDoc;
      expect(doc.file_digest_format).toBe('vg-fd-v2');
      expect(doc.entries.map(e => e.file_digest)).toEqual([fileDigestV2('staging.env', Buffer.from(ENV_FILE, 'utf8'))]);

      // A second write of an unchanged tree keeps the entry: nothing left to convert.
      const again = await captureLog(() => baselineCommand('.', { write: true, includeCritical: true }));
      expect(again.log).toContain('kept 1, added 0, dropped 0 (no longer found)');
      expect(again.log).not.toContain('converted');
      const { code, doc: after } = await scanJson();
      expect(code).toBe(0);
      expect(after.diagnostics?.some(x => x.code === 'baseline.outdated') ?? false).toBe(false);
    });

    it('a scoped --write refuses while old file digests sit outside its path, then works after a full write', async () => {
      await seedOldBaseline();
      write('other/b.ts', `export const k = "${KEY_C}";\n`);
      commit('a second finding elsewhere');
      const before = baselineText();
      const refused = await capture(() => baselineCommand('other', { write: true, includeCritical: true }));
      expect(refused.code).toBe(2);
      expect(refused.err).toContain('would keep entries outside that path whose file_digest is a plain SHA-256');
      expect(refused.err).toContain('vault-guard baseline --write');
      expect(refused.err).toContain('Nothing was written.');
      expect(baselineText()).toBe(before);

      expect((await capture(() => baselineCommand('.', { write: true, includeCritical: true }))).code).toBe(0);
      expect((await capture(() => baselineCommand('other', { write: true, includeCritical: true }))).code).toBe(0);
      expect(baselineText()).not.toContain(plainSha(ENV_FILE));
      expect((JSON.parse(baselineText()) as WrittenDoc).entries).toHaveLength(2);
    });

    it('--trust-base: a head cannot supply an entry for its own file, in the old form or the new', async () => {
      write('.vault-guard.json', CONFIG);
      write('README.md', 'nothing here\n');
      commit('base: the rule, no finding, no baseline');
      git(dir, ['branch', 'base-snapshot']);
      git(dir, ['checkout', '-q', '-b', 'feature']);
      write('staging.env', ENV_FILE);
      commit('feature: add the env file');
      const entry = await oldEntry();
      for (const file_digest of [plainSha(ENV_FILE), fileDigestV2('staging.env', Buffer.from(ENV_FILE, 'utf8'))]) {
        writeBaseline({
          version: 1,
          content_fingerprint_format: 'vg-fp-v3',
          file_digest_format: 'vg-fd-v2',
          fingerprints: [],
          entries: [{ ...entry, file_digest }],
        });
        commit('feature: baseline it');
        // The entry is a real one: without --trust-base it suppresses the finding.
        expect((await scanJson()).code).toBe(0);
        const { code, doc } = await scanJson('base-snapshot');
        expect(code).toBe(1);
        expect(doc.run.baseline_suppressed ?? 0).toBe(0);
        expect(doc.results.map(r => r.file)).toEqual(['staging.env']);
        expect(doc.diagnostics?.some(x => x.code === 'baseline.outdated') ?? false).toBe(false);
      }
    });

    it('--trust-base: an old-form entry on the base still suppresses, with the notice', async () => {
      await seedOldBaseline();
      git(dir, ['branch', 'base-snapshot']);
      write('README.md', 'an unrelated change\n');
      commit('head: unrelated');
      const { code, doc } = await scanJson('base-snapshot');
      expect(code).toBe(0);
      expect(doc.run.baseline_suppressed).toBe(1);
      expect(doc.diagnostics?.find(x => x.code === 'baseline.outdated')?.ctx.legacy_format).toBe('sha256 file_digest');
    });
  });

  /**
   * Audit 2026-12-08, L1. A diagnostic's `path` is shared output; the
   * baseline's absolute path carried the home directory (a username) into
   * JSON on a plain scan. It is relative to the repository root in every mode.
   */
  describe('baseline diagnostics name the baseline by a repository-relative path', () => {
    const sha = (t: string): string => createHash('sha256').update(t, 'utf8').digest('hex');

    it('baseline.outdated on a plain scan, from the root and from a subdirectory', async () => {
      write('src/a.ts', `export const k = "${KEY_A}";\n`);
      writeBaseline({
        version: 1,
        fingerprints: [],
        entries: [
          {
            fingerprint: sha(`vg-fp-v2\0src/a.ts\0anthropic\0${sha(KEY_A)}`),
            rule: 'anthropic',
            file: 'src/a.ts',
            line: 1,
            severity: 'critical',
            count: 1,
          },
        ],
      });
      commit('base with a v2 baseline');
      for (const cwd of [dir, path.join(dir, 'src')]) {
        process.chdir(cwd);
        const r = await capture(() => scanCommand('.', 'json', false));
        const doc = JSON.parse(r.stdout) as JsonDoc;
        const d = doc.diagnostics?.find(x => x.code === 'baseline.outdated');
        expect(d?.ctx.path).toBe('.vault-guard.baseline.json');
        expect(r.stdout).not.toContain(dir);
      }
    });

    it('baseline.invalid on a plain scan', async () => {
      write('src/a.ts', `export const k = "${KEY_A}";\n`);
      write('.vault-guard.baseline.json', '{ not json');
      commit('a broken baseline');
      const r = await capture(() => scanCommand('.', 'json', false));
      const doc = JSON.parse(r.stdout) as JsonDoc;
      const d = doc.diagnostics?.find(x => x.code === 'baseline.invalid');
      expect(d).toBeDefined();
      expect(d?.ctx.path).toBe('.vault-guard.baseline.json');
      expect(r.stdout).not.toContain(dir);
    });
  });
});
