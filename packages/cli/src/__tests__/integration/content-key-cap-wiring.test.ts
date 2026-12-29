import { createHash } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { fileDigestV2 } from '@vaultcompass/vault-guard-core';
import { baselineCommand } from '../../commands/baseline';
import { scanCommand } from '../../commands/scan';
import { capture, commitAll, git, initRepo, parse, pemKey, tmpDir, write } from './git-fixture';

/**
 * The CLI's wiring of the derivation cap (audit 2026-12-08, L3).
 *
 * The core tests pin the mechanism with small caps (`ContentKeyRun(3)`). What
 * they cannot see is whether `scan` and `baseline --write` act on it: the
 * `fingerprint.cap_exceeded` diagnostic, the text line, and the writer
 * refusing to write. The commands build their run with the default cap of
 * 10,000, which is minutes of scrypt, so this file lowers the DEFAULT to 3
 * by replacing the class the commands construct. Everything else is the real
 * code, and the commands are not changed to make this possible.
 */
jest.mock('../../../../core/src/value-digest', () => {
  const actual = jest.requireActual('../../../../core/src/value-digest');
  class LowCapRun extends actual.ContentKeyRun {
    constructor(cap = 3) {
      super(cap);
    }
  }
  return { ...actual, ContentKeyRun: LowCapRun };
});

const TEST_CAP = 3;

/** A distinct, made-up vendor-shaped key per index. */
const key = (i: number): string =>
  ['sk-ant-', 'api03-', 'Kq7mZr2xVb9nTd4wHs6yLc3p', 'Jf8gRu5eNa1vBt0iOy7kPd2s', `Xw4hEj6uCi${String(i).padStart(2, '0')}`].join('');

describe('the CLI acts on the derivation cap', () => {
  const originalCwd = process.cwd();
  let dir: string;
  const baselinePath = (): string => path.join(dir, '.vault-guard.baseline.json');

  beforeEach(() => {
    dir = tmpDir('vg-cap-wiring-');
    initRepo(dir);
    process.chdir(dir);
  });

  afterEach(() => {
    process.chdir(originalCwd);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  /** Five distinct value-bearing findings in one file: two more than the cap. */
  function seedFiveKeys(): void {
    write(dir, 'src/keys.ts', [0, 1, 2, 3, 4].map(i => `export const k${i} = "${key(i)}";`).join('\n') + '\n');
    commitAll(dir, 'five keys');
  }

  it('scan -f json: findings past the cap are reported without a content fingerprint, and the run raises fingerprint.cap_exceeded', async () => {
    seedFiveKeys();
    const r = await capture(() => scanCommand('.', 'json', false));
    expect(r.code).toBe(1);
    const doc = parse(r.stdout);
    const ms = doc.results.flatMap(x => x.matches);
    expect(ms).toHaveLength(5);
    expect(ms.filter(m => (m as { content_fingerprint?: string }).content_fingerprint !== undefined)).toHaveLength(TEST_CAP);
    for (const m of ms) expect(m.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(doc.run.blocking_matches).toBe(5);
    const caps = doc.diagnostics?.filter(d => d.code === 'fingerprint.cap_exceeded') ?? [];
    expect(caps).toHaveLength(1);
    expect(caps[0].severity).toBe('warning');
    expect(caps[0].ctx).toEqual(expect.objectContaining({ findings: 2, cap: TEST_CAP }));
  });

  it('scan -f sarif carries the same diagnostic', async () => {
    seedFiveKeys();
    const r = await capture(() => scanCommand('.', 'sarif', false));
    expect(r.code).toBe(1);
    expect(r.stdout).toContain('fingerprint.cap_exceeded');
  });

  it('text mode with a baseline prints the capped line, and a v3 entry for a finding past the cap does not hide it', async () => {
    // The real key of the fifth finding, from a run of its own (one finding, under the cap).
    write(dir, 'src/keys.ts', `export const k4 = "${key(4)}";\n`);
    commitAll(dir, 'the fifth key alone');
    const alone = parse((await capture(() => scanCommand('.', 'json', false))).stdout);
    expect(alone.results.flatMap(x => x.matches)).toHaveLength(1);
    const fifth = alone.results[0].matches[0] as { content_fingerprint?: string };
    expect(fifth.content_fingerprint).toMatch(/^[0-9a-f]{64}$/);
    write(dir, 'src/keys.ts', [0, 1, 2, 3, 4].map(i => `export const k${i} = "${key(i)}";`).join('\n') + '\n');
    write(
      dir,
      '.vault-guard.baseline.json',
      JSON.stringify({
        version: 1,
        content_fingerprint_format: 'vg-fp-v3',
        fingerprints: [],
        entries: [{ fingerprint: fifth.content_fingerprint, rule: 'anthropic', file: 'src/keys.ts', line: 5, severity: 'critical', count: 1 }],
      }),
    );
    commitAll(dir, 'a baseline for the fifth key');

    const r = await capture(() => scanCommand('.', 'text', false));
    expect(r.code).toBe(1);
    expect(r.log).toContain(`Content fingerprints capped: 2 value-bearing finding(s) beyond the first ${TEST_CAP} distinct derivations got none`);
    expect(r.log).toContain('no vg-fp-v3 baseline entry can hide them in this run');
    expect(r.log).toContain('Suppressed: 0 by baseline');
  });

  it('baseline --write refuses, writing nothing and exiting 2, when the content keys would exceed the cap', async () => {
    seedFiveKeys();
    const r = await capture(() => baselineCommand('.', { write: true, includeCritical: true }));
    expect(r.code).toBe(2);
    expect(r.err).toContain(`found more than ${TEST_CAP} distinct value-bearing findings to accept (2 over)`);
    expect(r.err).toContain('Nothing was written.');
    expect(fs.existsSync(baselinePath())).toBe(false);
  });

  it('baseline --write refuses the same way when the file digests of marker-only findings would exceed the cap', async () => {
    for (let i = 0; i < 4; i++) write(dir, `keys/id${i}.pem`, pemKey(i).replace('MIIEvQIBADAN', `MIIEvQIBADA${i}`));
    commitAll(dir, 'four key files');
    const r = await capture(() => baselineCommand('.', { write: true, includeCritical: true }));
    expect(r.code).toBe(2);
    expect(r.err).toContain(`reached its limit of ${TEST_CAP} slow derivations (1 file(s) with a marker-only finding got no file digest)`);
    expect(r.err).toContain('Nothing was written.');
    expect(fs.existsSync(baselinePath())).toBe(false);
  });

  /** Commit without reading the machine's or the user's git configuration. */
  function commitIsolated(message: string): void {
    const env = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null' };
    git(dir, ['add', '-A', '-f'], env);
    git(dir, ['commit', '-q', '-m', message], env);
  }

  /**
   * Five committed key files (cap: 3) and a baseline with one entry for each,
   * whose file_digest is in the old form or the new one, file by file.
   */
  async function seedMarkerBaseline(forms: Array<'old' | 'new'>): Promise<void> {
    const bytes = forms.map((_f, i) => Buffer.from(pemKey(i).replace('MIIEvQIBADAN', `MIIEvQIBADA${i}`), 'utf8'));
    bytes.forEach((b, i) => write(dir, `keys/id${i}.pem`, b));
    commitIsolated('key files');
    const doc = parse((await capture(() => scanCommand('.', 'json', false))).stdout);
    expect(doc.results.map(r => r.file).sort()).toEqual(forms.map((_f, i) => `keys/id${i}.pem`));
    const entries = forms.map((form, i) => {
      const file = `keys/id${i}.pem`;
      const m = doc.results.find(r => r.file === file)?.matches[0];
      return {
        fingerprint: m?.fingerprint,
        rule: m?.type,
        file,
        line: m?.line,
        severity: m?.severity,
        count: 1,
        file_digest: form === 'old' ? createHash('sha256').update(bytes[i]).digest('hex') : fileDigestV2(file, bytes[i]),
      };
    });
    write(dir, '.vault-guard.baseline.json', JSON.stringify({ version: 1, content_fingerprint_format: 'vg-fp-v3', fingerprints: [], entries }));
    commitIsolated('a baseline for the key files');
  }

  it('a baseline of old-form file digests past the cap suppresses them all and raises no fingerprint.cap_exceeded', async () => {
    await seedMarkerBaseline(['old', 'old', 'old', 'old', 'old']);
    const r = await capture(() => scanCommand('.', 'json', false));
    expect(r.code).toBe(0);
    const doc = parse(r.stdout);
    expect(doc.run.baseline_suppressed).toBe(5);
    expect(doc.diagnostics?.map(d => d.code)).toEqual(['baseline.outdated']);
    const text = await capture(() => scanCommand('.', 'text', false));
    expect(text.code).toBe(0);
    expect(text.log).not.toContain('Content fingerprints capped');
  });

  it('in a mixed baseline the capped line and the diagnostic count only the files that needed a digest', async () => {
    await seedMarkerBaseline(['new', 'new', 'old', 'old', 'new']);
    const r = await capture(() => scanCommand('.', 'json', false));
    expect(r.code).toBe(1);
    const doc = parse(r.stdout);
    expect(doc.results.map(x => x.file)).toEqual(['keys/id4.pem']);
    expect(doc.run.baseline_suppressed).toBe(4);
    const cap = doc.diagnostics?.find(d => d.code === 'fingerprint.cap_exceeded');
    expect(cap?.ctx).toEqual(expect.objectContaining({ findings: 0, file_digests: 1, cap: TEST_CAP }));
    const text = await capture(() => scanCommand('.', 'text', false));
    expect(text.code).toBe(1);
    expect(text.log).toContain(
      ' 1 file(s) with a marker-only finding got no file digest, so no vg-fd-v2 baseline entry can hide the findings in them either.' +
        ' A finding hidden by an entry in the old plain SHA-256 form is not counted.',
    );
  });

  it('a write within the cap still works, so the refusals above are the cap and nothing else', async () => {
    write(dir, 'src/keys.ts', `export const k0 = "${key(0)}";\n`);
    write(dir, 'keys/id.pem', pemKey());
    commitAll(dir, 'one key and one key file');
    const r = await capture(() => baselineCommand('.', { write: true, includeCritical: true }));
    expect(r.code).toBe(0);
    expect(fs.existsSync(baselinePath())).toBe(true);
    const scan = await capture(() => scanCommand('.', 'json', false));
    expect(scan.code).toBe(0);
    expect(parse(scan.stdout).diagnostics?.some(d => d.code === 'fingerprint.cap_exceeded') ?? false).toBe(false);
  });
});
