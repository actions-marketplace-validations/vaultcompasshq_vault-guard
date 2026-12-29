import crypto from 'crypto';
import path from 'path';

import { applyBaseline, type BaselineEntry } from '../baseline';
import { rootPositionalFingerprint } from '../match-fingerprint';
import type { FileScanResult } from '../scan-output';
import { contentKeyCapDiagnostic } from '../scan-output';
import type { SecretMatch } from '../types';
import { ContentKeyRun, fileDigestV2, legacyFileDigestSha256 } from '../value-digest';

/**
 * Which findings a baseline suppresses when its marker-only entries hold a
 * file_digest in the old form (the plain SHA-256), the new one (vg-fd-v2), or
 * one that matches neither, with the derivation cap below, at and above the
 * number of files.
 *
 * The `reported` and `legacy` columns were recorded by running this table
 * against the reader that always derived the new form first (issue 284).
 * Comparing the old form first must not move any of them.
 */

type Form = 'old' | 'new' | 'stale';

const root = path.resolve('/repo');
const bytesFor = (name: string): Buffer => Buffer.from(`CORP_DB_PASS=tulip-harbor-${name}\n`, 'utf8');
const abs = (name: string): string => path.join(root, `${name}.env`);

const match = (over: Partial<SecretMatch> = {}): SecretMatch => ({
  type: 'corp-db-pass',
  value: 'CORP(27c)',
  line: 1,
  column: 0,
  offset: 0,
  matchLength: 27,
  severity: 'high',
  ...over,
});

function digestFor(name: string, form: Form): string {
  if (form === 'old') return legacyFileDigestSha256(bytesFor(name));
  if (form === 'new') return fileDigestV2(`${name}.env`, bytesFor(name));
  return legacyFileDigestSha256(Buffer.from('some earlier content of the file\n', 'utf8'));
}

const entryFor = (name: string, form: Form, over: Partial<BaselineEntry> = {}): BaselineEntry => ({
  fingerprint: rootPositionalFingerprint(root, abs(name), match()),
  severity: 'high',
  count: 1,
  rule: 'corp-db-pass',
  file: `${name}.env`,
  line: 1,
  file_digest: digestFor(name, form),
  ...over,
});

function apply(results: FileScanResult[], entries: BaselineEntry[], run: ContentKeyRun) {
  return applyBaseline(results, { fingerprints: new Set(), entries }, {
    anchor: root,
    contentRoot: root,
    isValueBearing: () => false,
    readBytes: f => bytesFor(path.basename(f, '.env')),
    contentKeys: run,
  });
}

const NAMES = ['a', 'b', 'c'];
const threeFiles = (): FileScanResult[] => NAMES.map(n => ({ file: abs(n), matches: [match()] }));

interface Row {
  /** The form or forms of the entries for files a, b and c, in entry order. */
  forms: [Form[], Form[], Form[]];
  cap: number;
  /** The files whose finding stays reported. */
  reported: string;
  /** Findings suppressed through the old form. */
  legacy: number;
  /** Files the diagnostic counts as having got no file digest. */
  noDigest: number;
}

const ALL_OLD: Row['forms'] = [['old'], ['old'], ['old']];
const ALL_NEW: Row['forms'] = [['new'], ['new'], ['new']];
const ALL_STALE: Row['forms'] = [['stale'], ['stale'], ['stale']];
const OLD_FIRST: Row['forms'] = [['old'], ['new'], ['new']];
const OLD_BETWEEN: Row['forms'] = [['new'], ['old'], ['new']];
const ONE_OF_EACH: Row['forms'] = [['stale'], ['old'], ['new']];
const BOTH_IN_ONE: Row['forms'] = [['old', 'new'], ['new', 'old'], ['stale', 'old']];

const TABLE: Row[] = [
  { forms: ALL_OLD, cap: 0, reported: '', legacy: 3, noDigest: 0 },
  { forms: ALL_OLD, cap: 1, reported: '', legacy: 3, noDigest: 0 },
  { forms: ALL_OLD, cap: 3, reported: '', legacy: 3, noDigest: 0 },
  { forms: ALL_OLD, cap: 4, reported: '', legacy: 3, noDigest: 0 },
  { forms: ALL_NEW, cap: 0, reported: 'abc', legacy: 0, noDigest: 3 },
  { forms: ALL_NEW, cap: 1, reported: 'bc', legacy: 0, noDigest: 2 },
  { forms: ALL_NEW, cap: 3, reported: '', legacy: 0, noDigest: 0 },
  { forms: ALL_NEW, cap: 4, reported: '', legacy: 0, noDigest: 0 },
  { forms: ALL_STALE, cap: 0, reported: 'abc', legacy: 0, noDigest: 3 },
  { forms: ALL_STALE, cap: 1, reported: 'abc', legacy: 0, noDigest: 2 },
  { forms: ALL_STALE, cap: 3, reported: 'abc', legacy: 0, noDigest: 0 },
  { forms: ALL_STALE, cap: 4, reported: 'abc', legacy: 0, noDigest: 0 },
  // An old-form file still takes its place in the cap: were it given back,
  // file b here would be suppressed at cap 1 and file c at cap 2.
  { forms: OLD_FIRST, cap: 0, reported: 'bc', legacy: 1, noDigest: 2 },
  { forms: OLD_FIRST, cap: 1, reported: 'bc', legacy: 1, noDigest: 2 },
  { forms: OLD_FIRST, cap: 2, reported: 'c', legacy: 1, noDigest: 1 },
  { forms: OLD_FIRST, cap: 3, reported: '', legacy: 1, noDigest: 0 },
  { forms: OLD_FIRST, cap: 4, reported: '', legacy: 1, noDigest: 0 },
  { forms: OLD_BETWEEN, cap: 0, reported: 'ac', legacy: 1, noDigest: 2 },
  { forms: OLD_BETWEEN, cap: 1, reported: 'c', legacy: 1, noDigest: 1 },
  { forms: OLD_BETWEEN, cap: 2, reported: 'c', legacy: 1, noDigest: 1 },
  { forms: OLD_BETWEEN, cap: 3, reported: '', legacy: 1, noDigest: 0 },
  { forms: ONE_OF_EACH, cap: 0, reported: 'ac', legacy: 1, noDigest: 2 },
  { forms: ONE_OF_EACH, cap: 1, reported: 'ac', legacy: 1, noDigest: 1 },
  { forms: ONE_OF_EACH, cap: 2, reported: 'ac', legacy: 1, noDigest: 1 },
  { forms: ONE_OF_EACH, cap: 3, reported: 'a', legacy: 1, noDigest: 0 },
  { forms: ONE_OF_EACH, cap: 4, reported: 'a', legacy: 1, noDigest: 0 },
  // Two entries for one finding: the new form is used when it can be derived.
  { forms: BOTH_IN_ONE, cap: 0, reported: '', legacy: 3, noDigest: 0 },
  { forms: BOTH_IN_ONE, cap: 1, reported: '', legacy: 2, noDigest: 0 },
  { forms: BOTH_IN_ONE, cap: 3, reported: '', legacy: 1, noDigest: 0 },
  { forms: BOTH_IN_ONE, cap: 4, reported: '', legacy: 1, noDigest: 0 },
];

const label = (r: Row): string => `${r.forms.map(f => f.join('+')).join(', ')} at cap ${r.cap}`;

describe('old and new file digests under the derivation cap', () => {
  afterEach(() => jest.restoreAllMocks());

  it.each(TABLE.map(r => [label(r), r] as const))('suppresses the recorded findings: %s', (_name, row) => {
    const entries = NAMES.flatMap((n, i) => row.forms[i].map(form => entryFor(n, form)));
    const out = apply(threeFiles(), entries, new ContentKeyRun(row.cap));
    expect(out.results.map(r => path.basename(r.file, '.env')).join('')).toBe(row.reported);
    expect(out.suppressed).toBe(3 - row.reported.length);
    expect(out.legacySuppressed).toBe(row.legacy);
    expect(out.legacyFileDigestSuppressed).toBe(row.legacy);
  });

  // Two findings that share a position (two copies of a file) and differ in
  // severity: which entry the first one uses up decides the second.
  it.each([
    ['new critical, old low', 0, 'critical', 'low', 'high', 1],
    ['new critical, old low', 1, 'critical', 'low', 'high', 0],
    ['new low, old critical', 0, 'low', 'critical', 'high', 1],
    ['new low, old critical', 1, 'low', 'critical', '', 1],
  ] as const)('uses up the recorded entry when both forms match: %s at cap %i', (_n, cap, newSev, oldSev, reported, legacy) => {
    const results: FileScanResult[] = [{ file: abs('a'), matches: [match({ severity: 'low' }), match({ severity: 'high' })] }];
    const entries = [entryFor('a', 'old', { severity: oldSev }), entryFor('a', 'new', { severity: newSev })];
    const out = apply(results, entries, new ContentKeyRun(cap));
    expect(out.results.flatMap(r => r.matches.map(m => m.severity)).join()).toBe(reported);
    expect(out.legacyFileDigestSuppressed).toBe(legacy);
  });

  it.each(TABLE.map(r => [label(r), r] as const))('counts only files left without a digest they needed: %s', (_name, row) => {
    const entries = NAMES.flatMap((n, i) => row.forms[i].map(form => entryFor(n, form)));
    const run = new ContentKeyRun(row.cap);
    apply(threeFiles(), entries, run);
    expect(run.overCapFileDigests).toBe(row.noDigest);
    expect(run.capExceeded).toBe(row.noDigest > 0);
    expect(contentKeyCapDiagnostic(run).ctx.file_digests).toBe(row.noDigest > 0 ? row.noDigest : undefined);
  });

  // Two findings in file a, then a new-form file b: file a takes one place in
  // the cap, whatever the form of its entries and in whichever order, so at
  // cap 2 file b still gets its digest. Recorded from the same earlier reader.
  const A_OLD_OLD = [{ form: 'old', line: 1 }, { form: 'old', line: 2 }] as const;
  const A_NEW_OLD = [{ form: 'new', line: 1 }, { form: 'old', line: 2 }] as const;
  const A_OLD_NEW = [{ form: 'old', line: 1 }, { form: 'new', line: 2 }] as const;
  // The same bytes in the index and on disk: two copies, one place.
  const A_TWO_COPIES = [{ form: 'old', line: 1 }, { form: 'old', line: 1, source: 'worktree' }] as const;
  it.each([
    ['old then old', 0, A_OLD_OLD, 'b1', 2, 0],
    ['old then old', 1, A_OLD_OLD, 'b1', 2, 1],
    ['old then old', 2, A_OLD_OLD, '', 2, 2],
    ['new then old', 0, A_NEW_OLD, 'a1,b1', 1, 0],
    ['new then old', 1, A_NEW_OLD, 'b1', 1, 1],
    ['new then old', 2, A_NEW_OLD, '', 1, 2],
    ['old then new', 0, A_OLD_NEW, 'a2,b1', 1, 0],
    ['old then new', 1, A_OLD_NEW, 'b1', 1, 1],
    ['old then new', 2, A_OLD_NEW, '', 1, 2],
    ['old in two copies', 0, A_TWO_COPIES, 'b1', 2, 0],
    ['old in two copies', 1, A_TWO_COPIES, 'b1', 2, 1],
    ['old in two copies', 2, A_TWO_COPIES, '', 2, 2],
  ] as const)('one file takes one place in the cap: %s, then a new-form file, at cap %i', (_n, cap, inA, reported, legacy, places) => {
    const found = inA.map(f => match({ line: f.line, offset: f.line * 30, ...('source' in f ? { source: f.source } : {}) }));
    const entries = [
      ...inA.map((f, i) => entryFor('a', f.form, { fingerprint: rootPositionalFingerprint(root, abs('a'), found[i]), line: f.line })),
      entryFor('b', 'new'),
    ];
    const run = new ContentKeyRun(cap);
    const out = apply([{ file: abs('a'), matches: found }, { file: abs('b'), matches: [match()] }], entries, run);
    expect(out.results.flatMap(r => r.matches.map(m => `${path.basename(r.file, '.env')}${m.line}`)).join()).toBe(reported);
    expect(out.legacyFileDigestSuppressed).toBe(legacy);
    expect(run.derivations).toBe(places);
  });

  it.each([
    ['old form only', ['old'], 10],
    ['old form only, past the cap', ['old'], 0],
    ['both forms', ['old', 'new'], 10],
  ] as const)('reads a file once, however many of its findings the baseline names: %s', (_n, forms, cap) => {
    const found = Array.from({ length: 40 }, (_x, i) => match({ line: i + 1, offset: i * 30 }));
    const entries = found.map((m, i) =>
      entryFor('a', forms[i % forms.length], { fingerprint: rootPositionalFingerprint(root, abs('a'), m), line: m.line }),
    );
    const readBytes = jest.fn(() => bytesFor('a'));
    const out = applyBaseline([{ file: abs('a'), matches: found }], { fingerprints: new Set(), entries }, {
      anchor: root,
      contentRoot: root,
      isValueBearing: () => false,
      readBytes,
      contentKeys: new ContentKeyRun(cap),
    });
    expect(out.suppressed).toBe(40);
    expect(readBytes).toHaveBeenCalledTimes(1);
  });

  it('derives nothing for a file whose entries all hold the old form', () => {
    const entries = NAMES.map(n => entryFor(n, 'old'));
    const slow = jest.spyOn(crypto, 'scryptSync');
    expect(apply(threeFiles(), entries, new ContentKeyRun(10)).legacyFileDigestSuppressed).toBe(3);
    expect(slow).not.toHaveBeenCalled();
    // The spy sees the derivations of this module: one new-form file is one call.
    const newForm = entryFor('a', 'new');
    slow.mockClear();
    apply(threeFiles(), [newForm], new ContentKeyRun(10));
    expect(slow).toHaveBeenCalledTimes(1);
  });

  it('the diagnostic says what the count leaves out', () => {
    const run = new ContentKeyRun(1);
    apply(threeFiles(), [entryFor('a', 'new'), entryFor('b', 'old'), entryFor('c', 'new')], run);
    expect(contentKeyCapDiagnostic(run).ctx).toEqual({
      findings: 0,
      file_digests: 1,
      cap: 1,
      detail:
        '0 value-bearing finding(s) beyond the first 1 distinct derivations in this run were given no content ' +
        'fingerprint (it is a deliberately slow derivation). They are still reported and still count toward the ' +
        'exit; their only published key is the positional fingerprint, and no vg-fp-v3 baseline entry can suppress ' +
        'them in this run. 1 file(s) with a marker-only finding were given no file digest because of the same ' +
        'limit, so no vg-fd-v2 baseline entry can suppress the findings in them in this run. A finding suppressed ' +
        'by an entry in the old plain SHA-256 form needs no file digest and is not counted.',
    });
  });
});
