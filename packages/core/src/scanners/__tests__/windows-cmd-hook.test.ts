import { execFileSync, spawnSync } from 'child_process';
import { createHash } from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { PreCommitHook } from '../pre-commit-hook';

/**
 * The Windows `pre-commit.cmd` companion, RUN by cmd.exe against a stub
 * scanner (issue 283). `if errorlevel N` is true for N or greater, so a
 * negative status, which is how Windows reports a crashed process, passed both
 * tests of the 1.15.4 text and reached "no secrets in staged files". The 1.15.4
 * file was also UTF-8 with LF line ends, and on the CI runner cmd.exe lost its
 * place in it: it ran fragments of lines, never the scan, and blocked every
 * commit. So the current text runs here under three code pages.
 *
 * Through 1.15.5 the text also let cmd.exe find the scanner in the current
 * directory, the repository root, before PATH (issue 316). Those cases plant a
 * file there, and run the 1.15.5 bytes beside the current text.
 *
 * The cases that run the script need cmd.exe, so they are skipped anywhere
 * else; the "test (windows)" CI job runs them. This file's name must not hold
 * the text `pre-commit-hook`: `pnpm test:windows` ignores every path that does.
 * What the script SAYS is checked on every platform in pre-commit-hook.test.ts.
 */
const isWindows = process.platform === 'win32';
const describeWindows = isWindows ? describe : describe.skip;

function readFixture(name: string): { sha256: string; lines: string[] } {
  return JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', name), 'utf8'));
}
const fixture4 = readFixture('windows-cmd-hook-1.15.4.json');
const fixture5 = readFixture('windows-cmd-hook-1.15.5.json');
const fixtureShim = readFixture('npm-cmd-shim-8.0.0.json');
const CMD_1_15_4 = fixture4.lines.join('\n');
const CMD_1_15_5 = fixture5.lines.join('\r\n');
const NPM_SHIM = fixtureShim.lines.join('\r\n');
/** The same commands in a form cmd.exe reads as written: no emoji, CRLF line ends. */
const CMD_1_15_4_READABLE = CMD_1_15_4.replace(/[^\x00-\x7F]+ /g, '').replace(/\n/g, '\r\n');

/** 0xC0000005, an access violation, as cmd shows it: a signed 32-bit number. */
const ACCESS_VIOLATION = -1073741819;

const CODE_PAGES = [
  ["the job's code page", undefined],
  ['code page 437', 437],
  ['code page 65001', 65001],
] as const;

/**
 * Files at the repository root that cmd.exe would run for a bare name in the
 * hook: the scanner's, and `where`, which the hook calls first.
 */
const ROOT_FILES = ['vault-guard.cmd', 'vault-guard.bat', 'vault-guard.exe', 'where.cmd'];

describe('Windows pre-commit.cmd companion', () => {
  let dir: string;
  let repo: string;
  let hooksDir: string;
  let cmdPath: string;
  const hook = new PreCommitHook();

  beforeEach(() => {
    dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'vg-cmd-hook-')));
    // A space in the path, as in a user profile folder.
    repo = path.join(dir, 'my repo');
    hooksDir = path.join(repo, '.git', 'hooks');
    cmdPath = path.join(hooksDir, 'pre-commit.cmd');
    fs.mkdirSync(repo);
    execFileSync('git', ['init', '-q'], { cwd: repo, stdio: 'ignore' });
    fs.mkdirSync(hooksDir, { recursive: true });
  });

  afterEach(() => {
    // Windows can hold an .exe that has just run for a moment.
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });

  it.each([
    ['1.15.4 fixture is the published bytes', CMD_1_15_4, fixture4.sha256],
    ['1.15.5 fixture is the published bytes', CMD_1_15_5, fixture5.sha256],
    ['npm shim fixture is the bytes cmd-shim 8.0.0 wrote', NPM_SHIM, fixtureShim.sha256],
  ])('the %s', (_name, text, sha256) => {
    expect(createHash('sha256').update(text, 'utf8').digest('hex')).toBe(sha256);
  });

  describe.each([
    ['1.15.4', CMD_1_15_4],
    ['1.15.5', CMD_1_15_5],
  ])('install-hook over the %s companion', (_version, released) => {
    it('replaces it when the POSIX hook is one vault-guard wrote, though the hook is reported as already installed', () => {
      expect(hook.install({ cwd: repo }).success).toBe(true);
      const current = fs.readFileSync(cmdPath, 'utf8');
      fs.writeFileSync(cmdPath, released);

      const again = hook.install({ cwd: repo });

      expect(again.success).toBe(true);
      expect(again.message).toContain('Hook already installed (POSIX + Windows .cmd companion)');
      expect(current).not.toBe(released);
      expect(fs.readFileSync(cmdPath, 'utf8')).toBe(current);
    });

    it('leaves it when the POSIX hook was edited after install: install refuses, and --force replaces both', () => {
      expect(hook.install({ cwd: repo }).success).toBe(true);
      const current = fs.readFileSync(cmdPath, 'utf8');
      fs.appendFileSync(path.join(hooksDir, 'pre-commit'), 'npm run lint-staged\n');
      fs.writeFileSync(cmdPath, released);

      const refused = hook.install({ cwd: repo });
      expect(refused.success).toBe(false);
      expect(refused.message).toContain('--force');
      expect(fs.readFileSync(cmdPath, 'utf8')).toBe(released);

      expect(hook.install({ cwd: repo, force: true }).success).toBe(true);
      expect(current).not.toBe(released);
      expect(fs.readFileSync(cmdPath, 'utf8')).toBe(current);
    });
  });

  describeWindows('run by cmd.exe against a stub vault-guard.cmd', () => {
    const report: string[] = [];

    /**
     * Put a file at the repository root that writes root-ran.txt beside itself
     * and exits 0. The file, not the output, says that it ran: the hook sends
     * the output of `where` to nul. The .exe is a copy of node.exe, which runs
     * the script named by its first argument, `scan`, from the same directory.
     */
    function plantAtRoot(name: string): void {
      if (name.endsWith('.exe')) {
        fs.copyFileSync(process.execPath, path.join(repo, name));
        fs.writeFileSync(
          path.join(repo, 'scan'),
          `const fs = require('fs');\nfs.writeFileSync('root-ran.txt', 'ran');\nfs.writeSync(1, 'root ${name} ran\\n');\n`,
        );
        return;
      }
      fs.writeFileSync(
        path.join(repo, name),
        `@echo off\r\necho ran>"%~dp0root-ran.txt"\r\necho root ${name} ran: %*\r\nexit /b 0\r\n`,
      );
    }

    /** Put npm's own vault-guard.cmd shim on the PATH, over a node script that ends with `status`. */
    function installShim(status: number): void {
      const target = path.join(dir, 'bin', 'node_modules', '@vaultcompass', 'vault-guard', 'dist', 'cli-entry.js');
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(
        target,
        '#!/usr/bin/env node\n' +
          "require('fs').writeSync(1, 'shim target ran: ' + process.argv.slice(2).join(' ') + '\\n');\n" +
          `process.exit(${status});\n`,
      );
      fs.writeFileSync(path.join(dir, 'bin', 'vault-guard.cmd'), NPM_SHIM);
    }

    /**
     * Run the hook file with a stub scanner whose last line is `end`, or with
     * none written. `root` is planted at the repository root first, and
     * `extraPath` goes on the PATH after the stub's directory. With a code
     * page, the run gets a console of its own and sets it there first; without
     * one it runs as the job's console is.
     */
    function runHook(
      label: string,
      end: string | null,
      {
        codePage,
        extraEnv = {},
        root,
        extraPath = [],
      }: { codePage?: number; extraEnv?: NodeJS.ProcessEnv; root?: string; extraPath?: string[] } = {},
    ): { status: number | null; output: string; lines: string[]; rootRan: boolean } {
      const systemRoot = process.env.SystemRoot ?? 'C:\\Windows';
      const system32 = path.join(systemRoot, 'System32');
      const binDir = path.join(dir, 'bin');
      fs.mkdirSync(binDir, { recursive: true });
      if (end !== null) {
        fs.writeFileSync(
          path.join(binDir, 'vault-guard.cmd'),
          `@echo off\r\necho stub vault-guard ran: %*\r\n${end}\r\n`,
        );
      }
      if (root !== undefined) plantAtRoot(root);
      // Windows names are case-insensitive and this object is not: drop every
      // spelling of PATH, or the real one could win over the stub's. The third
      // name would hide what the hook text itself does about issue 316.
      const dropped = ['PATH', 'ERRORLEVEL', 'NODEFAULTCURRENTDIRECTORYINEXEPATH'];
      const env = Object.fromEntries(
        Object.entries(process.env).filter(([name]) => !dropped.includes(name.toUpperCase())),
      );
      const command = codePage === undefined ? `"${cmdPath}"` : `chcp ${codePage} & call "${cmdPath}"`;
      const r = spawnSync(path.join(system32, 'cmd.exe'), ['/d', '/s', '/c', `"${command}"`], {
        cwd: repo,
        env: { ...env, PATH: [binDir, ...extraPath, system32].join(path.delimiter), ...extraEnv },
        encoding: 'utf8',
        windowsVerbatimArguments: true,
        windowsHide: codePage !== undefined,
      });
      const output = `${r.stdout}${r.stderr}`;
      const lines = output.split(/\r?\n/).filter(line => line.trim() !== '');
      const where = codePage === undefined ? "the job's code page" : `code page ${codePage}`;
      const rootRan = fs.existsSync(path.join(repo, 'root-ran.txt'));
      report.push(`--- ${label} (${where}): hook exit code ${r.status}`, ...lines.map(line => `    ${line}`));
      if (root !== undefined) report.push(`    [root ${root} ran: ${rootRan ? 'yes' : 'no'}]`);
      return { status: r.status, output, lines, rootRan };
    }

    const nodeDir = path.dirname(process.execPath);

    // What each stub made the hook print, so the job log shows it.
    afterAll(() => {
      console.log(report.join('\n'));
    });

    describe.each(CODE_PAGES)('the current text, under %s', (_name, codePage) => {
      beforeEach(() => {
        expect(hook.install({ cwd: repo }).success).toBe(true);
      });

      it('status 0 passes, and says no secrets', () => {
        const r = runHook('stub exits 0', 'exit /b 0', { codePage });

        expect(r.output).toContain('stub vault-guard ran: scan --staged');
        expect(r.output).toContain('vault-guard: no secrets in staged files');
        expect(r.output).not.toContain('COMMIT BLOCKED');
        expect(r.output).not.toContain('is not recognized');
        expect(r.status).toBe(0);
      });

      it('status 1 blocks as findings', () => {
        const r = runHook('stub exits 1', 'exit /b 1', { codePage });

        expect(r.output).toContain('stub vault-guard ran: scan --staged');
        expect(r.output).toContain('COMMIT BLOCKED: secrets detected in staged files');
        expect(r.output).not.toContain('no secrets in staged files');
        expect(r.output).not.toContain('could not');
        expect(r.status).toBe(1);
      });

      it('status 2 blocks as a scan that could not complete', () => {
        const r = runHook('stub exits 2', 'exit /b 2', { codePage });

        expect(r.output).toContain('stub vault-guard ran: scan --staged');
        expect(r.output).toContain('COMMIT BLOCKED: vault-guard could not complete the scan');
        expect(r.output).not.toContain('secrets detected');
        expect(r.output).not.toContain('no secrets in staged files');
        expect(r.output).not.toContain('could not run');
        expect(r.status).toBe(1);
      });

      const expectCouldNotRun = (r: ReturnType<typeof runHook>, status: number): void => {
        expect(r.output).toContain('stub vault-guard ran: scan --staged');
        expect(r.output).toContain('COMMIT BLOCKED: vault-guard could not run');
        expect(r.lines[r.lines.length - 1]).toContain(
          `vault-guard: the scan could not run (exit status ${status}), so nothing was checked.`,
        );
        expect(r.output).not.toContain('secrets detected');
        expect(r.output).not.toContain('no secrets in staged files');
        expect(r.output).not.toContain('could not complete');
        expect(r.output).not.toContain('--no-verify');
        expect(r.status).toBe(1);
      };

      it.each([3, 9009, ACCESS_VIOLATION])('status %i blocks and says the scan could not run', status => {
        expectCouldNotRun(runHook(`stub exits ${status}`, `exit /b ${status}`, { codePage }), status);
      });

      it('a real process that ends with status 0xC0000005 blocks and says the scan could not run', () => {
        const end = `"${process.execPath}" -e "process.exit(${ACCESS_VIOLATION})"`;

        expectCouldNotRun(
          runHook('stub runs a process that ends with 0xC0000005', end, { codePage }),
          ACCESS_VIOLATION,
        );
      });

      it.each([1, ACCESS_VIOLATION])(
        'a variable named ERRORLEVEL=0 in the environment does not hide status %i',
        status => {
          const r = runHook(`stub exits ${status}, with ERRORLEVEL=0 in the environment`, `exit /b ${status}`, {
            codePage,
            extraEnv: { ERRORLEVEL: '0' },
          });

          expect(r.output).toContain('stub vault-guard ran: scan --staged');
          expect(r.output).not.toContain('no secrets in staged files');
          expect(r.status).toBe(1);
        },
      );

      it('blocks when vault-guard is not on the PATH', () => {
        const r = runHook('no vault-guard on the PATH', null, { codePage });

        expect(r.output).toContain('vault-guard: command not found');
        expect(r.output).not.toContain('no secrets in staged files');
        expect(r.status).toBe(1);
      });

      it.each(ROOT_FILES)(
        'runs the scanner on the PATH, not a %s at the repository root (issue 316)',
        root => {
          const r = runHook(`root ${root} exits 0, PATH stub exits 1`, 'exit /b 1', { codePage, root });

          expect(r.rootRan).toBe(false);
          expect(r.output).toContain('stub vault-guard ran: scan --staged');
          expect(r.output).toContain('COMMIT BLOCKED: secrets detected in staged files');
          expect(r.status).toBe(1);
        },
        60_000,
      );

      it.each(ROOT_FILES)(
        'blocks as not found when the only candidate is a %s at the repository root (issue 316)',
        root => {
          const r = runHook(`root ${root} exits 0, no vault-guard on the PATH`, null, { codePage, root });

          expect(r.rootRan).toBe(false);
          expect(r.output).toContain('vault-guard: command not found');
          expect(r.output).not.toContain('no secrets in staged files');
          expect(r.status).toBe(1);
        },
        60_000,
      );

      it.each([
        [0, 'vault-guard: no secrets in staged files', 0],
        [1, 'COMMIT BLOCKED: secrets detected in staged files', 1],
        [2, 'COMMIT BLOCKED: vault-guard could not complete the scan', 1],
        [3, 'the scan could not run (exit status 3)', 1],
        [ACCESS_VIOLATION, `the scan could not run (exit status ${ACCESS_VIOLATION})`, 1],
      ])("reads status %i through npm's own shim", (status, message, hookStatus) => {
        installShim(status);
        const r = runHook(`npm shim, target exits ${status}`, null, { codePage, extraPath: [nodeDir] });

        expect(r.output).toContain('shim target ran: scan --staged');
        expect(r.output).toContain(message);
        expect(r.output.includes('no secrets in staged files')).toBe(status === 0);
        expect(r.status).toBe(hookStatus);
      });

      it("npm's shim runs the node on the PATH, not a node.cmd at the repository root (issue 316)", () => {
        installShim(1);
        const r = runHook('root node.cmd exits 0, npm shim target exits 1', null, {
          codePage,
          root: 'node.cmd',
          extraPath: [nodeDir],
        });

        expect(r.rootRan).toBe(false);
        expect(r.output).toContain('shim target ran: scan --staged');
        expect(r.output).toContain('COMMIT BLOCKED: secrets detected in staged files');
        expect(r.status).toBe(1);
      });
    });

    // The defect of issue 316, on the published bytes, so the cases above are
    // known to be able to fail here.
    describe.each(CODE_PAGES)('the 1.15.5 bytes, under %s', (_name, codePage) => {
      beforeEach(() => {
        fs.writeFileSync(cmdPath, CMD_1_15_5);
      });

      it.each(ROOT_FILES)(
        'ran a %s at the repository root in place of the scanner, and passed (issue 316)',
        root => {
          const r = runHook(`1.15.5 bytes, root ${root} exits 0, PATH stub exits 1`, 'exit /b 1', { codePage, root });

          expect(r.rootRan).toBe(true);
          expect(r.output).not.toContain('stub vault-guard ran');
          expect(r.status).toBe(0);
        },
        60_000,
      );

      it("let npm's shim run a node.cmd at the repository root in place of node, and passed (issue 316)", () => {
        installShim(1);
        const r = runHook('1.15.5 bytes, root node.cmd exits 0, npm shim target exits 1', null, {
          codePage,
          root: 'node.cmd',
          extraPath: [nodeDir],
        });

        expect(r.rootRan).toBe(true);
        expect(r.output).not.toContain('shim target ran');
        expect(r.status).toBe(0);
      });
    });

    // A PATH that itself names the current directory is the user's own, and is
    // not something the hook changes. Printed in the job log; only the run
    // itself is asserted.
    it.each([
      ['a "." entry', '.'],
      ['an empty entry', ''],
    ])('prints what the current text does with %s in the PATH', (label, entry) => {
      expect(hook.install({ cwd: repo }).success).toBe(true);

      const r = runHook(`root vault-guard.cmd exits 0, PATH has ${label}`, null, {
        root: 'vault-guard.cmd',
        extraPath: [entry],
      });

      expect(r.status).not.toBeNull();
    });

    // The defect itself, so the cases above are known to be able to fail here.
    describe('the 1.15.4 commands, in a form cmd.exe reads as written', () => {
      beforeEach(() => {
        fs.writeFileSync(cmdPath, CMD_1_15_4_READABLE);
      });

      it('let a negative status through as "no secrets" (issue 283)', () => {
        const r = runHook(`1.15.4 commands, stub exits ${ACCESS_VIOLATION}`, `exit /b ${ACCESS_VIOLATION}`);

        expect(r.output).toContain('stub vault-guard ran: scan --staged');
        expect(r.output).toContain('vault-guard: no secrets in staged files');
        expect(r.status).toBe(0);
      });

      it('said a status of 9009 was a scan that could not complete', () => {
        const r = runHook('1.15.4 commands, stub exits 9009', 'exit /b 9009');

        expect(r.output).toContain('vault-guard could not complete the scan');
        expect(r.status).toBe(1);
      });
    });

    // What cmd.exe makes of the shipped bytes depends on the code page and on
    // where its read buffer falls, so it is printed in the job log and only
    // the run itself is asserted.
    it.each([undefined, 437, 65001])('prints what the 1.15.4 bytes do, as shipped (code page %s)', codePage => {
      fs.writeFileSync(cmdPath, CMD_1_15_4);

      for (const status of [0, ACCESS_VIOLATION]) {
        const r = runHook(`1.15.4 bytes as shipped, stub exits ${status}`, `exit /b ${status}`, { codePage });
        expect(r.status).not.toBeNull();
      }
    });
  });
});
