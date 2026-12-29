import * as fs from 'fs';
import * as path from 'path';
import { scanCommand } from '../../commands/scan';
import { fixCommand } from '../../commands/fix';
import { capture, commitAll, git, initRepo, runCli, tmpDir, write } from './git-fixture';

/**
 * Messages the 2026-12-09 audit (section 4) found wrong or misleading. Each
 * test pins the text a user reads; no exit status and no JSON key changes
 * here.
 *
 * Secret-shaped values are assembled from fragments at run time so no
 * real-looking credential sits in the repository.
 */

const VENDOR_KEY = ['sk-ant-', 'api03-', 'Zg7kP2mQxN4RvT8wYhLs6FjEbDcA9uKp'].join('');
const leakLine = `const k = ${JSON.stringify(VENDOR_KEY)};\n`;

describe('messages from the 2026-12-09 audit, section 4', () => {
  const originalCwd = process.cwd();
  let dir: string;

  beforeEach(() => {
    dir = tmpDir('vg-msg-audit-');
    process.chdir(dir);
  });

  afterEach(() => {
    process.chdir(originalCwd);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  describe('(a) a plain scan does not say a commit was blocked', () => {
    it('a directory scan that fails says the scan failed, and names no commit', async () => {
      write(dir, 'prod.ts', leakLine);

      const r = await capture(() => scanCommand('.', 'text'));

      expect(r.code).toBe(1);
      expect(r.log).toContain('❌ BLOCKED: Scan failed -- remove the secrets listed above, then scan again');
      expect(r.log).not.toMatch(/commit/i);
    });

    it('a --staged scan, which is what the hook runs, keeps the commit wording', async () => {
      initRepo(dir);
      write(dir, 'prod.ts', leakLine);
      git(dir, ['add', 'prod.ts']);

      const r = await capture(() => scanCommand('.', 'text', true));

      expect(r.code).toBe(1);
      expect(r.log).toContain('❌ BLOCKED: Commit blocked -- remove secrets before pushing');
      expect(r.log).not.toContain('Scan failed');
    });
  });

  describe('(b) the warning hint names a flag the scan command accepts', () => {
    it('points to --format json, not --json', async () => {
      // An inline directive is a suppression the run reports as a diagnostic.
      write(dir, 'prod.ts', `const k = ${JSON.stringify(VENDOR_KEY)}; // vault-guard: ignore-line\n`);

      const r = await capture(() => scanCommand('.', 'text'));

      expect(r.code).toBe(0);
      expect(r.err).toContain('1 warning(s) -- run with --format json for details');
      expect(r.err).not.toContain('run with --json');
    });
  });

  describe('(c) fix prints no success line after a path it could not find', () => {
    it('a single missing file: the error, then "nothing was checked", never "All files clean"', async () => {
      const r = await capture(() => fixCommand(['cfg.js']));

      expect(r.err).toContain('File not found: cfg.js');
      expect(r.log).not.toContain('All files clean');
      expect(r.log).toContain('Nothing was checked: the file named was not found.');
      // Exit status unchanged in this patch.
      expect(r.code).toBe(0);
    });

    it('one clean file and one missing: says what was and was not checked', async () => {
      write(dir, 'ok.ts', 'export const x = 1;\n');

      const r = await capture(() => fixCommand(['ok.ts', 'missing.ts']));

      expect(r.log).not.toContain('All files clean');
      expect(r.log).toContain('No secrets in the 1 file(s) that exist; 1 path(s) not found and not checked.');
      expect(r.code).toBe(0);
    });

    it('a file with a secret and one missing: the summary says what was and was not checked', async () => {
      write(dir, 'prod.ts', leakLine);

      const r = await capture(() => fixCommand(['prod.ts', 'missing.ts']));

      expect(r.err).toContain('File not found: missing.ts');
      expect(r.log).toContain('Files with secrets: 1');
      expect(r.log).toContain('1 file(s) checked; 1 path(s) not found and not checked.');
      expect(r.code).toBe(1);
    });

    it('every file present and clean still says all files clean', async () => {
      write(dir, 'ok.ts', 'export const x = 1;\n');

      const r = await capture(() => fixCommand(['ok.ts']));

      expect(r.log).toContain('All files clean');
      expect(r.code).toBe(0);
    });
  });

  describe('(d) summary.files and run.files_scanned count different things', () => {
    it('summary.files is the number of files with findings, run.files_scanned the number scanned', async () => {
      write(dir, 'prod.ts', leakLine);
      write(dir, 'a.ts', 'export const a = 1;\n');
      write(dir, path.join('b', 'b.ts'), 'export const b = 2;\n');

      const r = await capture(() => scanCommand('.', 'json'));
      const doc = JSON.parse(r.stdout) as {
        summary: { files: number; secrets: number };
        run: { files_scanned: number };
        results: unknown[];
      };

      expect(doc.run.files_scanned).toBe(3);
      expect(doc.summary.files).toBe(1);
      expect(doc.summary.files).toBe(doc.results.length);
    });
  });
});

/**
 * Issue 314: a provider-format rule keeps its severity in a test path, so the
 * report says how a reviewed test value is recorded, and in which file.
 */
describe('a blocking provider-key finding in a test path says how to record a reviewed test value', () => {
  const originalCwd = process.cwd();
  let dir: string;

  const GCP_KEY = ['AIza', 'SyD3kQ9v', 'Zt7LmXw2', 'RbN8cHf5', 'JpU6gYe1', 'As4'].join('');
  const GCP_KEY_2 = ['AIza', 'SyB8nW4r', 'Hq6VtKz3', 'YdM9jPc7', 'LxG2sEu5', 'Fa1'].join('');
  const STRIPE_TEST_KEY = ['sk_', 'test_', 'Zg7kP2mQxN4RvT8wYhLs6FjE'].join('');
  const SERVICE_ACCOUNT = ['"type": ', '"service_account"'].join('');
  const line = (value: string): string => `const k = ${JSON.stringify(value)};\n`;

  const hint = (n: number): string =>
    `${n} blocking provider-key finding(s) in test paths. First confirm the value is not a live key; if it ever ` +
    'was one, rotate it instead of recording it. To record a reviewed test value, stage its file and run ' +
    'vault-guard baseline <file> --write --include-critical at the repository root: it accepts every blocking ' +
    'finding in that file into .vault-guard.baseline.json. A pull-request run reads that file from the base ref only.';
  const HINT_WORDS = 'reviewed test value';

  /** The arguments the printed hint tells the reader to run, for one file. */
  const printedArgs = (log: string, file: string): string[] => {
    const m = /run vault-guard (.+?) at the repository root/.exec(log);
    if (!m) throw new Error(`no command in: ${log}`);
    return m[1].split(' ').map(a => (a === '<file>' ? file : a));
  };

  beforeEach(() => {
    dir = tmpDir('vg-review-hint-');
    initRepo(dir);
    process.chdir(dir);
  });

  afterEach(() => {
    process.chdir(originalCwd);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('prints one line, once, however many findings it covers, before the closing line', async () => {
    write(dir, 'tests/redact.ts', line(GCP_KEY) + line(GCP_KEY_2));
    write(dir, 'src/keys.test.ts', line(VENDOR_KEY));

    const r = await capture(() => scanCommand('.', 'text'));

    expect(r.code).toBe(1);
    const lines = r.log.split('\n');
    expect(lines.filter(l => l.includes(HINT_WORDS))).toEqual([hint(3)]);
    expect(lines.indexOf(hint(3))).toBeLessThan(lines.findIndex(l => l.includes('BLOCKED: Scan failed')));
  });

  it('says to check the value, and to rotate a key that was ever live, before it names the command', async () => {
    write(dir, 'tests/redact.ts', line(GCP_KEY));

    const r = await capture(() => scanCommand('.', 'text'));

    const printed = r.log.split('\n').find(l => l.includes(HINT_WORDS)) ?? '';
    const check = 'First confirm the value is not a live key; if it ever was one, rotate it instead of recording it.';
    expect(printed).toContain(check);
    expect(printed.indexOf(check)).toBeLessThan(printed.indexOf('vault-guard baseline <file>'));
  });

  it('prints it on a --staged run and on a --trust-base run', async () => {
    write(dir, 'readme.txt', 'x\n');
    commitAll(dir, 'base');
    git(dir, ['checkout', '-q', '-b', 'topic']);
    write(dir, 'tests/redact.ts', line(GCP_KEY));
    git(dir, ['add', 'tests/redact.ts']);

    const staged = await capture(() => scanCommand('.', 'text', true));
    expect(staged.code).toBe(1);
    expect(staged.log.split('\n')).toContain(hint(1));

    git(dir, ['commit', '-q', '-m', 'topic']);
    const pr = await capture(() => scanCommand('.', 'text', false, undefined, 'main'));
    expect(pr.code).toBe(1);
    expect(pr.log.split('\n')).toContain(hint(1));
  });

  it.each([
    ['gcp-api-key', () => line(GCP_KEY)],
    ['stripe-test', () => line(STRIPE_TEST_KEY)],
    ['gcp-service-account', () => `{ ${SERVICE_ACCOUNT} }\n`],
  ])('following it as printed records a %s finding, and the run still counts it', async (rule, text) => {
    write(dir, 'readme.txt', 'x\n');
    commitAll(dir, 'base');
    // Not staged yet: a plain scan reports an untracked file too.
    write(dir, 'tests/redact.ts', text());
    const before = await capture(() => scanCommand('.', 'text'));
    expect(before.code).toBe(1);
    expect(before.log).toContain(rule);

    git(dir, ['add', 'tests/redact.ts']);
    const ran = runCli(printedArgs(before.log, 'tests/redact.ts'), dir);
    expect(ran.code).toBe(0);
    expect(fs.existsSync(path.join(dir, '.vault-guard.baseline.json'))).toBe(true);

    const after = await capture(() => scanCommand('.', 'text'));
    expect(after.code).toBe(0);
    expect(after.log).toContain('Suppressed: 1 by baseline');
    expect(after.log).not.toContain(HINT_WORDS);

    // The record is of that value, not of the file or the rule.
    write(dir, 'tests/redact.ts', text() + line(GCP_KEY_2));
    const other = await capture(() => scanCommand('.', 'text'));
    expect(other.code).toBe(1);
    expect(other.log).toContain('gcp-api-key');
  });

  it('a pull request cannot use it on itself: only a baseline on the base ref counts', async () => {
    write(dir, 'readme.txt', 'x\n');
    commitAll(dir, 'base');
    git(dir, ['checkout', '-q', '-b', 'topic']);
    write(dir, 'tests/redact.ts', line(GCP_KEY));
    git(dir, ['add', 'tests/redact.ts']);
    const first = await capture(() => scanCommand('.', 'text'));
    expect(runCli(printedArgs(first.log, 'tests/redact.ts'), dir).code).toBe(0);
    commitAll(dir, 'key and its baseline entry');

    const pr = await capture(() => scanCommand('.', 'text', false, undefined, 'main'));
    expect(pr.code).toBe(1);
    expect(pr.log).toContain('Suppressed: 0 by baseline');

    git(dir, ['checkout', '-q', '-b', 'next']);
    write(dir, 'other.txt', 'y\n');
    commitAll(dir, 'later change');
    const next = await capture(() => scanCommand('.', 'text', false, undefined, 'topic'));
    expect(next.code).toBe(0);
    expect(next.log).toContain('Suppressed: 1 by baseline');
  });

  describe('is not printed', () => {
    it('for a provider key outside a test path, and does not count it beside one inside', async () => {
      write(dir, 'src/prod.ts', line(GCP_KEY));
      const only = await capture(() => scanCommand('.', 'text'));
      expect(only.code).toBe(1);
      expect(only.log).not.toContain(HINT_WORDS);

      write(dir, 'tests/redact.ts', line(GCP_KEY));
      const both = await capture(() => scanCommand('.', 'text'));
      expect(both.log).toContain('Found 2 secrets');
      expect(both.log.split('\n')).toContain(hint(1));
    });

    it('because a directory above the scanned tree is named like a test tree', async () => {
      write(dir, 'tests/checkout/prod.ts', line(GCP_KEY));
      git(path.join(dir, 'tests/checkout'), ['init', '-q', '-b', 'main']);
      process.chdir(path.join(dir, 'tests/checkout'));

      const r = await capture(() => scanCommand('.', 'text'));

      expect(r.code).toBe(1);
      expect(r.log).not.toContain(HINT_WORDS);
    });

    it('for a generic rule, even when it blocks', async () => {
      // In the config, not the flag, so only the rule class keeps it out.
      write(dir, '.vault-guard.json', JSON.stringify({ fail_on: 'low' }));
      write(dir, 'tests/login.ts', `const password = ${JSON.stringify(['Tr0ub4dor', 'Xk9qLm'].join('-'))};\n`);

      const r = await capture(() => scanCommand('.', 'text'));

      expect(r.code).toBe(1);
      expect(r.log).toContain('password-in-code');
      expect(r.log).not.toContain(HINT_WORDS);
    });

    it.each(['acme-key', 'gcp-api-key'])('for a rule the project added itself, under the id %s', async id => {
      write(
        dir,
        '.vault-guard.json',
        JSON.stringify({ extra_patterns: [{ id,regex: 'acme_[a-z0-9]{12}', severity: 'critical' }] }),
      );
      write(dir, 'tests/acme.ts', line(['acme_', 'q7mzr2xvb9nt'].join('')));

      const r = await capture(() => scanCommand('.', 'text'));

      expect(r.code).toBe(1);
      expect(r.log).toContain(`critical  ${id}`);
      expect(r.log).not.toContain(HINT_WORDS);
    });

    it('for a finding below the threshold', async () => {
      write(dir, 'tests/redact.ts', line(STRIPE_TEST_KEY));

      const r = await capture(() => scanCommand('.', 'text', false, 'critical'));

      expect(r.code).toBe(0);
      expect(r.log).toContain('stripe-test');
      expect(r.log).not.toContain(HINT_WORDS);
    });

    it('when only the --fail-on flag makes it block, since baseline reads the config threshold', async () => {
      write(dir, '.vault-guard.json', JSON.stringify({ fail_on: 'critical' }));
      write(dir, 'tests/redact.ts', line(STRIPE_TEST_KEY));

      const r = await capture(() => scanCommand('.', 'text', false, 'high'));

      expect(r.code).toBe(1);
      expect(r.log).not.toContain(HINT_WORDS);
    });

    it('in JSON or SARIF, whose finding fields are what they were', async () => {
      write(dir, 'tests/redact.ts', line(GCP_KEY));
      git(dir, ['add', 'tests/redact.ts']);

      const json = await capture(() => scanCommand('.', 'json'));
      expect(json.code).toBe(1);
      expect(json.stdout + json.log + json.err).not.toContain(HINT_WORDS);
      const doc = JSON.parse(json.stdout) as { results: Array<{ matches: Array<Record<string, unknown>> }> };
      expect(Object.keys(doc)).toEqual(['version', 'scannedAt', 'summary', 'run', 'results']);
      expect(Object.keys(doc.results[0])).toEqual(['file', 'matches']);
      expect(Object.keys(doc.results[0].matches[0])).toEqual([
        'type',
        'severity',
        'line',
        'column',
        'offset',
        'value',
        'fingerprint',
        'content_fingerprint',
        'source',
      ]);

      const sarif = await capture(() => scanCommand('.', 'sarif'));
      expect(sarif.code).toBe(1);
      expect(sarif.stdout + sarif.log + sarif.err).not.toContain(HINT_WORDS);
      const result = (JSON.parse(sarif.stdout) as { runs: Array<{ results: Array<Record<string, unknown>> }> }).runs[0]
        .results[0];
      expect(Object.keys(result)).toEqual([
        'ruleId',
        'level',
        'message',
        'locations',
        'partialFingerprints',
        'properties',
      ]);
      expect(result.message).toEqual({ text: "Possible secret of type 'gcp-api-key'" });
      expect(result.properties).toEqual({ 'vault-guard/source': 'index' });
    });
  });
});
