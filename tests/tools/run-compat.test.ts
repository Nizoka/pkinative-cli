import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ARCHIVED_PATHS, CURRENT_FILES, CURRENT_TREES, findAllowList, OPTIONAL_TREES, parseAllowList, tagAvailable, vitestArguments } from '../../scripts/run-compat.ts';

// ── compat-previous (ported from pkinative's tests/tools/run-compat.test.ts) ──
//
// scripts/run-compat.ts runs the previous release's test suite, as tagged,
// against the current sources. The run itself is the `compat-previous` job
// of ci.yml; what is held here is what makes that run mean something: the
// allow-list names a real tag and argues every exclusion, the trees the
// runner copies exist, and no exclusion can swallow the CLI's suites.

const ROOT = process.cwd();
const path = findAllowList(ROOT);
const allow = parseAllowList(readFileSync(path as string, 'utf8'));

describe('the allow-list of the previous release', () => {
    it('exists, names a tag older than the version under development, and is the newest of the directory', () => {
        expect(path).not.toBeNull();
        expect(path).toMatch(new RegExp(`allow-${allow.tag.slice(1).replace(/\./g, '\\.')}\\.json$`));
        const current = (JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as { version: string }).version.split('.').map(Number);
        const previous = allow.tag.slice(1).split('.').map(Number);
        const cmp = previous.map((n, i) => n - (current[i] ?? 0)).find((d) => d !== 0) ?? 0;
        expect(cmp, `${allow.tag} is not older than ${current.join('.')}`).toBeLessThan(0);
    });

    it('never excludes a suite of the CLI wholesale', () => {
        // A directory-wide exclusion is legitimate only for the suites that
        // test the repository itself; a behaviour suite is excluded file by
        // file, and a core file test by test.
        const BEHAVIOUR = ['commands', 'utils', 'parity', 'fuzz', 'integration', 'interop', 'regression'];
        for (const e of allow.exclude) {
            expect(e.pattern, e.pattern).toMatch(/^tests\//);
            if (e.pattern.endsWith('/**')) {
                expect(e.kind, `${e.pattern} excludes a whole directory`).toBe('tree');
                for (const dir of BEHAVIOUR) expect(e.pattern, e.pattern).not.toBe(`tests/${dir}/**`);
            }
        }
        expect(allow.exclude.some((e) => e.pattern === 'tests/**' || e.pattern === '**' || (e.pattern === 'tests/cli.test.ts' && e.tests === undefined))).toBe(false);
    });
});

describe('vitestArguments', () => {
    it('passes the archived configuration, one --exclude per file, and one pattern for the named tests', () => {
        const args = vitestArguments({
            tag: 'v1.0.0',
            exclude: [
                { pattern: 'tests/docs/**', kind: 'tree', reason: 'x'.repeat(40) },
                { pattern: 'tests/cli.test.ts', kind: 'behaviour', reason: 'y'.repeat(40), tests: ['run: a command prints (a) stack', 'b.c'] },
            ],
        });
        expect(args).toEqual(['run', '--config', 'vitest.config.ts', '--exclude', 'tests/docs/**', '--testNamePattern', '^(?!(?:run: a command prints \\(a\\) stack|b\\.c)$)']);
        const pattern = new RegExp(args[args.length - 1] as string);
        // The named tests are left out, by their exact full name only.
        expect(pattern.test('run: a command prints (a) stack')).toBe(false);
        expect(pattern.test('b.c')).toBe(false);
        expect(pattern.test('bxc')).toBe(true);
        expect(pattern.test('run: a command prints (a) stack and more')).toBe(true);
        expect(vitestArguments({ tag: 'v1.0.0', exclude: [] })).toEqual(['run', '--config', 'vitest.config.ts']);
    });
});

describe('parseAllowList', () => {
    const entry = { pattern: 'tests/docs/**', kind: 'tree', reason: 'Repository-tree tests, not CLI behaviour: covered by the current suite.' };
    const list = (over: Record<string, unknown>, tag: unknown = 'v1.0.0'): string => JSON.stringify({ tag, exclude: [{ ...entry, ...over }] });

    it('accepts a tag and argued exclusions, of files and of named tests', () => {
        expect(parseAllowList(list({}))).toEqual({ tag: 'v1.0.0', exclude: [entry] });
        expect(parseAllowList(list({ pattern: 'tests/cli.test.ts', tests: ['a b'] })).exclude[0]?.tests).toEqual(['a b']);
    });

    it.each([
        ['a tag that is not vX.Y.Z', list({}, '1.0.0'), '"tag"'],
        ['exclusions that are not a list', JSON.stringify({ tag: 'v1.0.0', exclude: {} }), '"exclude"'],
        ['an exclusion without a pattern', list({ pattern: '' }), '"pattern"'],
        ['a reason that is a word, not a sentence', list({ reason: 'flaky' }), '"reason"'],
        ['a kind that is neither tree nor behaviour', list({ kind: 'skip' }), '"kind"'],
        ['named tests under a glob', list({ tests: ['a'] }), 'one test file, not a glob'],
        ['an empty list of named tests', list({ pattern: 'tests/cli.test.ts', tests: [] }), '"tests"'],
        ['a named test that is blank', list({ pattern: 'tests/cli.test.ts', tests: [' '] }), '"tests"'],
    ])('refuses %s', (_what, text, needle) => {
        expect(() => parseAllowList(text)).toThrow(needle);
    });
});

describe('the trees the runner assembles', () => {
    it('archives the suite and the configuration of the tag, never its sources', () => {
        expect(ARCHIVED_PATHS).toEqual(['tests', 'vitest.config.ts']);
        expect(OPTIONAL_TREES).toEqual(['dist']);
    });

    it('copies the current sources and only paths that exist, never over an archived one', () => {
        expect(CURRENT_TREES).toContain('src');
        for (const p of [...CURRENT_TREES, ...CURRENT_FILES]) expect(existsSync(join(ROOT, p)), p).toBe(true);
        for (const tree of [...CURRENT_TREES, ...OPTIONAL_TREES]) for (const archived of ARCHIVED_PATHS) expect(tree === archived || tree.startsWith(`${archived}/`), tree).toBe(false);
    });

    it('says a tag that is not in the clone is not available, rather than run nothing', () => {
        expect(tagAvailable(ROOT, 'v0.0.0-never-tagged')).toBe(false);
    });
});
