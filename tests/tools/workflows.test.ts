import { describe, expect, it } from 'vitest';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

// ── Workflow, supply-chain and contributor invariants ─────────────────
//
// None of this is visible to the type checker or to the suite proper: a
// floating action tag, a checkout that keeps the job token, a release job that
// publishes a 0.x version, an npm client that drifts between two publishes, a
// required check nothing reports. Each is locked here as a plain-text
// assertion on the files that carry it. Ported from pkinative's
// tests/tools/workflows.test.ts.

const ROOT = process.cwd();
const WORKFLOWS = join(ROOT, '.github', 'workflows');
const workflowFiles = readdirSync(WORKFLOWS).filter((f) => f.endsWith('.yml')).sort();
// Every assertion is a regex over file text: a CRLF checkout would mismatch
// them all silently, so line endings are normalised on the way in.
const lf = (text: string): string => text.replace(/\r\n/g, '\n');
const readWorkflow = (f: string): string => lf(readFileSync(join(WORKFLOWS, f), 'utf8'));
const readText = (...parts: string[]): string => lf(readFileSync(join(ROOT, ...parts), 'utf8'));

const HARDEN_RUNNER = 'step-security/harden-runner@';

/** Every step block of every job, in order, keyed by job id. */
function jobSteps(text: string): Map<string, string[]> {
    const jobs = new Map<string, string[]>();
    const jobsAt = text.search(/^jobs:\s*$/m);
    if (jobsAt < 0) return jobs;
    let job: string | null = null;
    let steps: string[] | null = null;
    for (const line of text.slice(jobsAt).split('\n').slice(1)) {
        const jobHead = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
        if (jobHead) { job = jobHead[1] ?? null; steps = null; continue; }
        if (/^ {4}steps:\s*$/.test(line) && job) { steps = []; jobs.set(job, steps); continue; }
        if (steps === null) continue;
        if (/^ {6}- /.test(line)) steps.push(line);
        else if (/^ {8,}\S/.test(line) && steps.length > 0) steps[steps.length - 1] += `\n${line}`;
    }
    return jobs;
}

/** One job's text, from its head to the next job head. */
const jobBody = (text: string, job: string): string =>
    new RegExp(`^  ${job}:\\s*\\n([\\s\\S]*?)(?=^  [A-Za-z0-9_-]+:\\s*$|(?![\\s\\S]))`, 'm').exec(text)?.[1] ?? '';

/** Every check a workflow reports: the matrix `name:` values, else the job `name:`, else the job id. */
function reported(file: string): string[] {
    const text = readWorkflow(file);
    const out: string[] = [];
    for (const job of jobSteps(text).keys()) {
        const body = jobBody(text, job);
        const name = /^ {4}name:\s*(.+?)\s*$/m.exec(body)?.[1] ?? job;
        if (name === '${{ matrix.name }}') out.push(...[...body.matchAll(/^\s+- \{ name: '?([^,']+)'?,/gm)].map((m) => m[1] ?? ''));
        else out.push(name);
    }
    return out;
}

const ruleset = JSON.parse(readText('.github', 'rulesets', 'main.json')) as {
    rules: Array<{ type: string; parameters?: { required_status_checks?: Array<{ context: string; integration_id?: number }>; code_scanning_tools?: Array<Record<string, string>> } }>;
};
const required = ruleset.rules.find((r) => r.type === 'required_status_checks')?.parameters?.required_status_checks ?? [];

// ── Actions: pinned, hardened, credential-free ───────────────────────

describe('every workflow', () => {
    const allFiles = workflowFiles.map((f) => ({ label: f, text: readWorkflow(f) }));

    it('is exactly the expected set of workflow files', () => {
        // A new workflow is a new holder of tokens; it arrives with its own assertions here.
        expect(workflowFiles).toEqual([
            'audit.yml', 'bench.yml', 'ci.yml', 'codeql.yml', 'conformance.yml', 'dependency-review.yml', 'docs.yml',
            'fuzz.yml', 'mutation.yml', 'publish.yml', 'sample-regression.yml', 'scorecard.yml',
        ]);
    });

    it('resolves every action to a single SHA across the tree, with a version comment', () => {
        const pins = new Map<string, Set<string>>();
        for (const { label, text } of allFiles) {
            for (const m of text.matchAll(/^\s*(?:- )?uses:\s*(\S+)[^\n]*$/gm)) {
                const ref = m[1] ?? '';
                expect(ref, `${label}: ${ref}`).toMatch(/^[^@\s]+@[0-9a-f]{40}$/);
                expect(m[0], `${label}: ${ref} lacks a "# vX[.Y[.Z]]" comment`).toMatch(/#\s*v\d+(?:\.\d+){0,2}\s*$/);
                const [action, sha] = ref.split('@') as [string, string];
                const key = action.startsWith('github/codeql-action/') ? 'github/codeql-action' : action;
                pins.set(key, new Set([...(pins.get(key) ?? []), sha]));
            }
        }
        for (const [action, shas] of pins) expect([...shas], `${action} is pinned to more than one SHA`).toHaveLength(1);
    });

    it('drops the checkout credentials, grants read-only at workflow level, and times out every job', () => {
        for (const { label, text } of allFiles) {
            for (const m of text.matchAll(/uses: actions\/checkout@[^\n]*\n((?:[ \t]+[^\n]*\n)*)/g)) {
                const block = (m[1] ?? '').split('\n').filter((l) => l.trim() !== '' && !/^\s+- /.test(l));
                expect(block.some((l) => /persist-credentials:\s*false/.test(l)), `${label}: checkout keeps credentials`).toBe(true);
            }
            const top = /^permissions:[ \t]*\n((?:[ \t]+\S[^\n]*\n)*)/m.exec(text);
            expect(top, `${label}: no workflow-level permissions`).not.toBeNull();
            for (const grant of (top?.[1] ?? '').split('\n').map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('#'))) {
                expect(grant, `${label}: workflow-level write`).toMatch(/^[a-z-]+:\s*read$/);
            }
            for (const job of jobSteps(text).keys()) expect(jobBody(text, job), `${label} › ${job}`).toMatch(/timeout-minutes:\s*\d+/);
        }
    });

    it('starts every job with harden-runner: block with an allow-list, or audit with a dated reason', () => {
        for (const f of workflowFiles) {
            for (const [job, steps] of jobSteps(readWorkflow(f))) {
                const first = steps[0] ?? '';
                expect(first, `${f} › ${job}`).toContain(HARDEN_RUNNER);
                expect(first, `${f} › ${job}`).not.toMatch(/^\s+if:/m);
                if (/egress-policy:\s*block\s*$/m.test(first)) {
                    const list = /allowed-endpoints:\s*>\s*\n((?:[ \t]+[a-z0-9.-]+:\d+[ \t]*(?:\n|$))+)/.exec(first)?.[1] ?? '';
                    const endpoints = list.split('\n').map((l) => l.trim()).filter((l) => l !== '');
                    expect(endpoints.length, `${f} › ${job}`).toBeGreaterThan(0);
                    for (const e of endpoints) expect(e).toMatch(/^[a-z0-9.-]+:443$/);
                } else {
                    expect(first, `${f} › ${job}`).toMatch(/egress-policy:\s*audit\s*#\s*\d{4}-\d{2}-\d{2}:\s*\S/);
                }
            }
        }
    });

    it('blocks egress on every job whose endpoints are known', () => {
        const blocking: Record<string, string[]> = {
            // conformance.yml runs on Windows and macOS too, where the vendor supports audit only (as pkinative's).
            'publish.yml': ['guard', 'build', 'publish', 'attest'],
            'audit.yml': ['audit'],
            'bench.yml': ['bench'],
            'sample-regression.yml': ['sample-regression'],
            'dependency-review.yml': ['dependency-review'],
            'docs.yml': ['verify', 'npm-drift'],
        };
        for (const [f, jobs] of Object.entries(blocking)) {
            const steps = jobSteps(readWorkflow(f));
            for (const job of jobs) expect(steps.get(job)?.[0], `${f} › ${job}`).toMatch(/egress-policy:\s*block\s*$/m);
        }
    });

    it('installs dependencies with --ignore-scripts', () => {
        for (const f of workflowFiles) {
            for (const m of readWorkflow(f).matchAll(/run: npm ci\b[^\n]*/g)) expect(m[0], f).toContain('npm ci --ignore-scripts');
        }
    });

    it('puts no expression of the event payload inside a run: script', () => {
        // Template injection: event data reaches a script through env only.
        for (const f of workflowFiles) {
            for (const step of [...jobSteps(readWorkflow(f)).values()].flat()) {
                const run = /run: [|>]?([\s\S]*)$/.exec(step)?.[1] ?? '';
                expect(run, f).not.toMatch(/\$\{\{\s*github\.event\./);
            }
        }
    });
});

// ── The required checks ──────────────────────────────────────────────

describe('the main ruleset', () => {
    it('requires exactly the checks the blocking workflows report, all from GitHub Actions, none path-filtered', () => {
        // Both directions: a required context nothing reports blocks every
        // pull request; a blocking job nobody requires is advisory in fact.
        // Every job of these four is blocking, `runtimes` and `compat-previous` included (as in pkinative).
        const blocking = ['ci.yml', 'conformance.yml', 'sample-regression.yml', 'dependency-review.yml'].flatMap(reported);
        expect(required.map((c) => c.context).sort()).toEqual(blocking.sort());
        for (const c of required) expect(c.integration_id, c.context).toBe(15368);
        for (const f of ['ci.yml', 'conformance.yml', 'sample-regression.yml', 'dependency-review.yml', 'codeql.yml']) {
            expect(readWorkflow(f), f).not.toMatch(/^\s+paths(-ignore)?:/m);
        }
    });

    it('requires no check of the advisory workflows: fuzz, mutation, bench, docs, audit, scorecard', () => {
        // Advisory by a ruleset that does not name them, never by a
        // continue-on-error that would paint a red run green.
        const contexts = new Set(required.map((c) => c.context));
        for (const f of ['fuzz.yml', 'mutation.yml', 'bench.yml', 'docs.yml', 'audit.yml', 'scorecard.yml']) {
            for (const name of reported(f)) expect(contexts.has(name), `${f} › ${name}`).toBe(false);
            expect(readWorkflow(f), f).not.toMatch(/^\s+continue-on-error:/m);
        }
    });

    it('requires CodeQL results over the workflows and the TypeScript, and waives signed commits in writing', () => {
        const scanning = ruleset.rules.find((r) => r.type === 'code_scanning')?.parameters?.code_scanning_tools ?? [];
        expect(scanning).toEqual([{ tool: 'CodeQL', security_alerts_threshold: 'high_or_higher', alerts_threshold: 'errors' }]);
        expect(ruleset.rules.some((r) => r.type === 'required_signatures')).toBe(false);
        expect(readText('CONTRIBUTING.md')).toContain('**Signed commits are not required.**');
        const codeql = readWorkflow('codeql.yml');
        expect(codeql).toMatch(/- \{ language: actions, build-mode: none \}/);
        expect(codeql).toMatch(/- \{ language: javascript-typescript, build-mode: none \}/);
    });

    it('protects release tags', () => {
        const tags = JSON.parse(readText('.github', 'rulesets', 'tags.json')) as { target: string; conditions: { ref_name: { include: string[] } }; rules: Array<{ type: string }>; bypass_actors: unknown[] };
        expect(tags.target).toBe('tag');
        expect(tags.conditions.ref_name.include).toEqual(['refs/tags/v*']);
        expect(tags.rules.map((r) => r.type).sort()).toEqual(['deletion', 'non_fast_forward', 'update']);
        expect(tags.bypass_actors).toEqual([]);
    });
});

// ── The gate is the only definition of green ─────────────────────────

describe('ci.yml', () => {
    const ci = readWorkflow('ci.yml');

    it('runs on every push and pull request, on three platforms and every LTS line engines.node names', () => {
        expect(ci).toMatch(/^on:\s*\n\s+push:\s*\n\s+branches: \[main, master\]\s*\n\s+pull_request:\s*\n\s+branches: \[main, master\]\s*$/m);
        expect(ci).toMatch(/^ {2}ci:\s*\n\s+name: \$\{\{ matrix\.name \}\}/m);
        expect(reported('ci.yml').sort()).toEqual(['ci (22)', 'ci (24)', 'ci (26)', 'compat-previous', 'macos', 'runtimes', 'windows', 'workflow lint']);
        const pinned = readText('.nvmrc').trim();
        expect(ci).toMatch(new RegExp(`name: 'ci \\(${pinned}\\)', os: ubuntu-latest, node-version: ${pinned},`));
        // One Linux leg per even (LTS) line of engines.node, and no advisory Current-line workflow beside them.
        const engines = (JSON.parse(readText('package.json')) as { engines: { node: string } }).engines.node;
        const lts = engines.split('||').map((range) => Number(/\d+/.exec(range)?.[0])).filter((n) => n % 2 === 0);
        expect(lts).toEqual([22, 24, 26]);
        for (const line of lts) expect(ci, `Node.js ${String(line)}`).toMatch(new RegExp(`name: 'ci \\(${String(line)}\\)', os: ubuntu-latest, node-version: ${String(line)},`));
        expect(workflowFiles).not.toContain('node-current.yml');
    });

    it('requires the PowerShell completion suite on every leg (REQUIRE_PWSH)', () => {
        for (const leg of ['ci (22)', 'ci (24)', 'ci (26)', 'windows', 'macos']) expect(ci, leg).toMatch(new RegExp(`name: '?${leg.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')}'?,[^\n]*pwsh: '1'`));
        expect(jobBody(ci, 'ci')).toMatch(/REQUIRE_PWSH: \$\{\{ matrix\.pwsh \}\}\s*\n\s+run: npx tsx scripts\/gate\.ts --ci --require-all/);
        expect(readWorkflow('conformance.yml')).toMatch(/REQUIRE_PWSH: '1'/);
    });

    it('runs the gate once per leg with --require-all, audits once, and lists no gate step by hand', () => {
        expect([...ci.matchAll(/run: npx tsx scripts\/gate\.ts --ci --require-all/g)]).toHaveLength(1);
        expect(ci).toMatch(/if: matrix\.audit\s*\n\s+run: npm audit --audit-level=high/);
        expect(ci).toMatch(/if: failure\(\)[\s\S]*upload-artifact[\s\S]*test-output\/\.gate\//);
        for (const step of ['typecheck:all', 'test:coverage', 'check:package', 'verify:docs', 'npm run lint', 'npm test']) {
            expect(jobBody(ci, 'ci'), step).not.toContain(`run: ${step}`);
        }
    });

    it('runs OpenSSL 3 on macOS rather than the LibreSSL `openssl`', () => {
        expect(jobBody(ci, 'ci')).toMatch(/if: runner\.os == 'macOS'[\s\S]*brew --prefix openssl@3/);
    });

    it('lints the workflows with zizmor, a checksum-verified actionlint, and reuse', () => {
        const job = jobBody(ci, 'workflow-lint');
        expect(job).toMatch(/uses: zizmorcore\/zizmor-action@[0-9a-f]{40} # v\d/);
        expect(job).toMatch(/min-severity: medium/);
        expect(job).toMatch(/ACTIONLINT_SHA256: [0-9a-f]{64}\s*$/m);
        expect(job.indexOf('sha256sum --check --strict')).toBeLessThan(job.indexOf('/actionlint" -color'));
    });

    it('runs reuse lint from a requirements file pinned by hash, with nothing built and nothing resolved', () => {
        // As pkinative's workflow lint: a Python tool is not a dev dependency,
        // so it is installed with every file by digest, no dependency
        // resolution and no source build.
        const job = jobBody(ci, 'workflow-lint');
        expect(job).toMatch(/pip install --require-hashes --no-deps --only-binary :all: -r scripts\/data\/reuse-requirements\.txt/);
        expect(job.indexOf('pip install --require-hashes')).toBeLessThan(job.indexOf('/reuse" lint'));
        expect(job).not.toMatch(/pipx|pip install reuse|REUSE_VERSION/);
        const requirements = readText('scripts', 'data', 'reuse-requirements.txt');
        const blocks = requirements.split('\n').filter((l) => /^[a-z]/.test(l));
        expect(blocks.some((l) => /^reuse==\d+\.\d+\.\d+ \\$/.test(l))).toBe(true);
        for (const block of blocks) expect(block, block).toMatch(/^[a-z0-9.-]+==[0-9][0-9a-z.]* \\$/);
        const pins = requirements.split('\n').filter((l) => l.trim() !== '' && !l.startsWith('#') && !/^[a-z]/.test(l));
        expect(pins.length).toBeGreaterThanOrEqual(blocks.length);
        for (const pin of pins) expect(pin, pin).toMatch(/^ {4}--hash=sha256:[0-9a-f]{64}(?: \\)?$/);
    });

    it('runs the previous release\'s suite against the current sources and build, with the tag fetched anonymously', () => {
        const job = jobBody(ci, 'compat-previous');
        expect(job).toMatch(/^ {4}name: compat-previous\s*$/m);
        expect(job).toMatch(/persist-credentials: false/);
        const fetch = job.indexOf('TAG=$(npx tsx scripts/run-compat.ts --print-tag)');
        const build = job.indexOf('run: npm run build');
        const run = job.indexOf('run: npm run compat:previous');
        expect(fetch).toBeGreaterThan(job.indexOf('npm ci --ignore-scripts'));
        expect(job).toContain('git fetch --no-tags --depth=1 origin "+refs/tags/${TAG}:refs/tags/${TAG}"');
        // The archived built-binary suite needs dist/: built before the run, or it would skip.
        expect(build).toBeGreaterThan(fetch);
        expect(run).toBeGreaterThan(build);
        expect(job).not.toMatch(/continue-on-error/);
        expect(required.map((c) => c.context)).toContain('compat-previous');
        expect((JSON.parse(readText('package.json')) as { scripts: Record<string, string> }).scripts['compat:previous']).toBe('npx tsx scripts/run-compat.ts');
    });
});

describe('README badges', () => {
    const readme = readText('README.md');
    it('name workflows that exist, this package, and this repository', () => {
        const badges = [...readme.matchAll(/actions\/workflows\/([a-z-]+\.yml)\/badge\.svg/g)].map((m) => m[1] ?? '');
        expect(badges.length).toBeGreaterThan(0);
        for (const file of badges) expect(workflowFiles, file).toContain(file);
        const pkg = JSON.parse(readText('package.json')) as { name: string };
        for (const m of readme.matchAll(/img\.shields\.io\/(?:npm|node)\/v\/([a-z-]+)/g)) expect(m[1]).toBe(pkg.name);
        for (const m of readme.matchAll(/securityscorecards\.dev[^)]*/g)) expect(m[0]).toContain('Nizoka/pkinative-cli');
        expect(readme).not.toMatch(/bestpractices\.dev\/projects\/<ID>/);
    });
});

describe('CONTRIBUTING.md', () => {
    it('states the deliberate divergences from pdfnative-cli', () => {
        const contributing = readText('CONTRIBUTING.md');
        expect(contributing).toContain('## Conformity with pdfnative-cli');
        for (const area of ['Package entry', '`govern`, `batch` commands', 'Coverage floors', 'harden-runner']) expect(contributing, area).toContain(`| ${area}`);
    });
});

describe('conformance.yml and sample-regression.yml', () => {
    it('require OpenSSL and the build, then run the interop and built-binary suites', () => {
        const conformance = readWorkflow('conformance.yml');
        expect(conformance).toMatch(/REQUIRE_INTEROP: '1'/);
        expect(conformance).toMatch(/GATE_REQUIRE_ARTIFACTS: '1'/);
        expect(conformance.indexOf('run: npm run build')).toBeLessThan(conformance.indexOf('npx vitest run tests/interop tests/integration'));
    });

    it('report the three checks the ruleset requires, on three platforms, with OpenSSL 3 on macOS', () => {
        const conformance = readWorkflow('conformance.yml');
        expect(conformance).toMatch(/^ {2}conformance:\s*\n\s+name: \$\{\{ matrix\.name \}\}/m);
        expect(reported('conformance.yml').sort()).toEqual(['conformance', 'conformance-macos', 'conformance-windows']);
        for (const os of ['ubuntu-latest', 'windows-latest', 'macos-latest']) expect(conformance, os).toContain(`os: ${os}`);
        expect(jobBody(conformance, 'conformance')).toMatch(/if: runner\.os == 'macOS'[\s\S]*brew --prefix openssl@3/);
        // The Windows runner's default shell is PowerShell: the version record is bash, said so.
        expect(conformance).toMatch(/- name: Record tool versions\s*\n\s+shell: bash/);
    });

    it('install both certificate linters pinned, in conformance (Linux) and in the publish build, and require them there', () => {
        for (const [file, job] of [['conformance.yml', 'conformance'], ['publish.yml', 'build']] as const) {
            const body = jobBody(readWorkflow(file), job);
            expect(body, file).toMatch(/ZLINT_SHA256: [0-9a-f]{64}/);
            expect(body.indexOf('sha256sum --check --strict'), file).toBeLessThan(body.indexOf('tar -xzf'));
            expect(body, file).toContain('pip install --require-hashes --no-deps --only-binary :all: -r scripts/data/lint-python-requirements.txt');
        }
        const publishBuild = jobBody(readWorkflow('publish.yml'), 'build');
        expect(publishBuild).toMatch(/ZLINT: \$\{\{ runner\.temp \}\}\/zlint_3\.7\.2_Linux_x86_64\/zlint/);
        expect(publishBuild).toMatch(/PKILINT_PYTHON: \$\{\{ runner\.temp \}\}\/lint-python\/bin\/python/);
        expect(publishBuild).toMatch(/^\s*files\.pythonhosted\.org:443\s*$/m);
        // conformance.yml: the pinned Linux builds on the Linux leg, their paths through GITHUB_ENV, and REQUIRE_LINT there only.
        const conformance = jobBody(readWorkflow('conformance.yml'), 'conformance');
        for (const step of (jobSteps(readWorkflow('conformance.yml')).get('conformance') ?? []).filter((s) => /Install (zlint|pkilint)/.test(s))) {
            expect(step).toMatch(/^\s+if: runner\.os == 'Linux'\s*$/m);
        }
        expect(conformance).toContain('echo "ZLINT=${RUNNER_TEMP}/zlint_${ZLINT_VERSION}_Linux_x86_64/zlint" >> "$GITHUB_ENV"');
        expect(conformance).toContain('echo "PKILINT_PYTHON=${RUNNER_TEMP}/lint-python/bin/python" >> "$GITHUB_ENV"');
        expect(conformance).toMatch(/- \{ name: conformance, os: ubuntu-latest, lint: '1' \}/);
        expect(conformance).toMatch(/REQUIRE_LINT: \$\{\{ matrix\.lint \}\}/);
        expect(readText('scripts', 'data', 'lint-python-requirements.txt')).toMatch(/^pkilint==\d+\.\d+\.\d+ \\$/m);
    });

    it('verify the samples on the built CLI and hold a re-pin to a CHANGELOG change', () => {
        const samples = readWorkflow('sample-regression.yml');
        expect(samples.indexOf('run: npm run build')).toBeLessThan(samples.indexOf('run: npx tsx scripts/verify-samples.ts'));
        expect(samples).toMatch(/BASE: \$\{\{ github\.event\.pull_request\.base\.sha \}\}/);
        expect(samples).toContain("grep -qx 'tests/regression/baselines/samples.sha256.json'");
        expect(samples).toContain("grep -qx 'CHANGELOG.md'");
    });
});

// ── publish.yml ──────────────────────────────────────────────────────

/** Whether a setup-node v6 step restores the npm cache, as the action decides it. */
function npmCacheEnabled(step: string, pkg: { packageManager?: string }): boolean {
    if (/^\s+cache:\s*['"]?npm['"]?\s*$/m.test(step)) return true;
    return (pkg.packageManager ?? '').startsWith('npm@') && !/^\s+package-manager-cache:\s*false\s*$/m.test(step);
}

describe('publish.yml', () => {
    const publish = readWorkflow('publish.yml');
    const jobs = jobSteps(publish);
    const pkg = JSON.parse(readText('package.json')) as { packageManager?: string };
    const grants = (job: string): string[] => {
        const block = /^ {4}permissions:\s*\n((?: {6}[a-z-]+:[^\n]*\n)+)/m.exec(jobBody(publish, job))?.[1] ?? '';
        return block.trim().split('\n').map((l) => l.replace(/#.*$/, '').trim()).sort();
    };
    const stepIndex = (job: string, needle: string | RegExp): number =>
        (jobs.get(job) ?? []).findIndex((s) => (typeof needle === 'string' ? s.includes(needle) : needle.test(s)));

    it('starts from a published release or a manual run, never from a tag push, without an NPM_TOKEN', () => {
        expect(publish).toMatch(/^on:\s*\n\s+release:\s*\n\s+types: \[published\]\s*\n\s+workflow_dispatch:\s*$/m);
        expect(publish).not.toMatch(/^\s+push:\s*$/m);
        expect(publish).not.toMatch(/secrets\.NPM_TOKEN/);
        expect(publish).toContain('SLSA Build L2');
    });

    it('runs guard → build → publish → attest, the npm-publish environment on one job, one release at a time', () => {
        expect([...jobs.keys()]).toEqual(['guard', 'build', 'publish', 'attest']);
        expect(jobBody(publish, 'build')).toMatch(/^ {4}needs:\s*guard\s*$/m);
        expect(jobBody(publish, 'publish')).toMatch(/^ {4}needs:\s*build\s*$/m);
        expect(jobBody(publish, 'attest')).toMatch(/^ {4}needs:\s*\[build, publish\]\s*$/m);
        expect([...publish.matchAll(/^\s*environment:/gm)]).toHaveLength(1);
        expect(jobBody(publish, 'publish')).toMatch(/^ {4}environment:\s*npm-publish\s*$/m);
        expect(publish).toMatch(/concurrency:\s*\n\s*group:\s*publish\s*\n\s*cancel-in-progress:\s*false/);
    });

    it('holds id-token: write only where nothing from the dev toolchain runs', () => {
        expect(grants('guard')).toEqual(['contents: read']);
        expect(grants('build')).toEqual(['contents: read']);
        expect(grants('publish')).toEqual(['contents: read', 'id-token: write']);
        expect(grants('attest')).toEqual(['attestations: write', 'contents: write', 'id-token: write']);
        const body = jobBody(publish, 'publish');
        expect(body).not.toMatch(/npm ci|npm run |npx |scripts\/|npm install/);
        const checkouts = (jobs.get('publish') ?? []).filter((s) => s.includes('actions/checkout@'));
        expect(checkouts).toHaveLength(1);
        expect(checkouts[0]).toMatch(/sparse-checkout: \.nvmrc\s*$/m);
    });

    it('refuses a branch, a mismatched tag and a 0.x version before any approval', () => {
        const guard = jobBody(publish, 'guard');
        expect(guard).not.toMatch(/(?:^\s*environment:|npm (?:ci|install|publish)|id-token)/m);
        expect(guard).toMatch(/if \[ "\$\{GITHUB_REF_TYPE\}" != "tag" \]; then[\s\S]*exit 1/);
        expect(guard).toContain('does not match package.json version');
        expect(guard).toMatch(/\[ "\$\{VERSION%%\.\*\}" = "0" \][\s\S]*no version below 1\.0\.0 is released/);
        const confirm = stepIndex('build', 'Confirm the guarded version');
        expect(confirm).toBeGreaterThanOrEqual(0);
        expect(confirm).toBeLessThan(stepIndex('build', 'run: npm ci --ignore-scripts'));
    });

    it('restores no dependency cache in a release job, and builds on the .nvmrc line', () => {
        const setups = [...jobs.values()].flat().filter((s) => s.includes('actions/setup-node@'));
        expect(setups).toHaveLength(3);
        for (const step of setups) {
            expect(npmCacheEnabled(step, pkg), step.split('\n')[0]).toBe(false);
            expect(step).toMatch(/node-version-file:\s*\.nvmrc/);
        }
        expect(npmCacheEnabled('      - uses: actions/setup-node@x\n        with:\n          node-version-file: .nvmrc', pkg)).toBe(true);
    });

    it('runs the publish gate with --require-all, packs once and hands the tarball on with its digests', () => {
        const order = ['run: npx tsx scripts/gate.ts --publish --require-all', 'run: npm pack --dry-run', 'Pack the tarball and record its digests', 'name: release-tarball'].map((n) => stepIndex('build', n));
        expect(order.every((i) => i >= 0), String(order)).toBe(true);
        expect([...order].sort((a, b) => a - b)).toEqual(order);
        const pack = (jobs.get('build') ?? [])[order[2] ?? 0] ?? '';
        expect(pack).toContain('TARBALL="pkinative-cli-${VERSION}.tgz"');
        expect(pack).toMatch(/INTEGRITY="sha512-\$\(openssl dgst -sha512 -binary/);
    });

    it('uploads exactly the handed-on tarball, after both digests and its version, with a client pinned by content', () => {
        const steps = jobs.get('publish') ?? [];
        const verify = stepIndex('publish', 'Verify the tarball against the build job');
        const client = stepIndex('publish', 'Fetch and verify the pinned npm client');
        const upload = stepIndex('publish', /publish "\.\/\$\{TARBALL\}"/);
        expect(verify).toBeLessThan(upload);
        expect(client).toBeLessThan(upload);
        expect(steps[verify]).toContain('sha256sum --check --strict');
        expect(steps[verify]).toContain('test "${TARBALL}" = "pkinative-cli-${VERSION}.tgz"');
        expect(steps[upload]).toMatch(/publish "\.\/\$\{TARBALL\}" --provenance --access public\s*$/m);
        const body = jobBody(publish, 'publish');
        const version = /^ {6}NPM_CLIENT_VERSION: (\d+)\.(\d+)\.(\d+)\s*$/m.exec(body);
        const [major, minor, patch] = (version ?? []).slice(1).map(Number);
        expect(major === 11 && ((minor ?? 0) > 5 || (minor === 5 && (patch ?? 0) >= 1))).toBe(true);
        expect(body).toMatch(/^ {6}NPM_CLIENT_INTEGRITY: sha512-[A-Za-z0-9+/]{86}==\s*$/m);
        expect(publish).not.toMatch(/npm install -g/);
    });

    it('attests the bytes npm serves, with the SBOMs and the Sigstore bundle attached to the release', () => {
        const attest = jobBody(publish, 'attest');
        const fetch = stepIndex('attest', 'Fetch the published tarball and check it against the build');
        expect(fetch).toBeLessThan(stepIndex('attest', 'npm audit signatures'));
        expect(stepIndex('attest', 'npm audit signatures')).toBeLessThan(stepIndex('attest', 'actions/attest-build-provenance@'));
        expect(attest).toContain('npm pack "pkinative-cli@${VERSION}"');
        expect(attest).toContain('npm sbom --sbom-format spdx --omit dev --package-lock-only > "pkinative-cli-${VERSION}.spdx.json"');
        for (const f of ['.tgz', '.cdx.json', '.spdx.json', '.toolchain.cdx.json', '.sigstore.json']) expect(attest).toContain(`"pkinative-cli-\${VERSION}${f}"`);
        expect(publish).not.toMatch(/gh release (create|edit|delete)/);
    });

    const attach = (): string => (jobs.get('attest') ?? []).find((s) => s.includes('gh release upload')) ?? '';
    const SIX = [...['.tgz', '.cdx.json', '.spdx.json', '.toolchain.cdx.json', '.sigstore.json'].map((f) => `"pkinative-cli-\${VERSION}${f}"`), '"SHA256SUMS"'];

    it('attaches the five attested files and a SHA256SUMS of them, written after the bundle', () => {
        const step = attach();
        expect(step).toMatch(/sha256sum \\\n(?:\s+"pkinative-cli-\$\{VERSION\}[^"]+" \\\n){4}\s+"pkinative-cli-\$\{VERSION\}\.sigstore\.json" > SHA256SUMS/);
        expect(step.indexOf('cp "${BUNDLE}"')).toBeLessThan(step.indexOf('> SHA256SUMS'));
        const upload = step.slice(step.indexOf('gh release upload'));
        expect([...upload.matchAll(/"(?:pkinative-cli-\$\{VERSION\}\.[a-z.]+|SHA256SUMS)"/g)].map((m) => m[0])).toEqual(SIX);
        expect(upload).toContain('--clobber --repo "${GITHUB_REPOSITORY}"');
    });

    it('fails the run when the release cannot be read, and never skips the upload in silence (pkinative #14)', () => {
        const step = attach();
        expect(step).toMatch(/if ! gh release view "v\$\{VERSION\}" --repo "\$\{GITHUB_REPOSITORY\}" --json tagName --jq \.tagName; then\s*\n\s+echo "::error::[^\n]+\n\s+exit 1\s*\n\s+fi/);
        expect(step).not.toMatch(/::notice::|::warning::/);
        expect(step).not.toMatch(/gh release view[^\n]*(?:>\s*\/dev\/null|2>&1)/);
        expect(step).not.toMatch(/\belse\b/);
        expect(step.indexOf('exit 1')).toBeLessThan(step.indexOf('gh release upload'));
    });

    it('reads the six names back from the release and holds the served files to the build digest and to SHA256SUMS', () => {
        const steps = jobs.get('attest') ?? [];
        const upload = steps.findIndex((s) => s.includes('gh release upload'));
        const check = steps.findIndex((s) => s.includes('name: Check the files the release carries'));
        expect(upload).toBeGreaterThan(-1);
        expect(check).toBe(upload + 1);
        const body = steps[check] ?? '';
        // EXPECTED names the same six as the upload, then the loop fetches the tarball and SHA256SUMS.
        expect([...body.matchAll(/"(?:pkinative-cli-\$\{VERSION\}\.[a-z.]+|SHA256SUMS)"/g)].map((m) => m[0])).toEqual([...SIX, SIX[0], '"SHA256SUMS"']);
        expect(body).toContain("--json assets --jq '.assets[].name'");
        expect(body).toMatch(/if \[ "\$\{ATTACHED\}" != "\$\{EXPECTED\}" \]; then\s*\n\s+echo "::error::[^\n]+\n[^\n]+\n\s+exit 1/);
        expect(body).toContain('"https://github.com/${GITHUB_REPOSITORY}/releases/download/v${VERSION}/${FILE}"');
        expect(body).toMatch(/curl --fail [^\n]*--proto '=https'/);
        expect(body).not.toMatch(/curl[^\n]*(?:GH_TOKEN|Authorization)/);
        expect(body).toContain('echo "${SHA256}  ${RUNNER_TEMP}/served/pkinative-cli-${VERSION}.tgz" | sha256sum --check --strict');
        expect(body).toContain('cmp "${RUNNER_TEMP}/served/SHA256SUMS" SHA256SUMS');
        // The download hosts the release URL redirects to.
        const harden = steps[0] ?? '';
        for (const host of ['release-assets.githubusercontent.com:443', 'objects.githubusercontent.com:443', 'uploads.github.com:443']) expect(harden, host).toContain(host);
    });
});

// ── Dependency hygiene and contributor defaults ──────────────────────

describe('dependency review, audit and defaults', () => {
    it('reviews every pull request for high vulnerabilities and licences, the MPL exception named package by package', () => {
        const review = readWorkflow('dependency-review.yml');
        expect(review).toMatch(/fail-on-severity:\s*high/);
        expect(review).toMatch(/allow-licenses:\s*MIT, ISC, BSD-2-Clause, BSD-3-Clause, Apache-2.0, 0BSD, CC0-1.0, Unlicense, BlueOak-1.0.0, Python-2.0\s*$/m);
        expect(review).not.toMatch(/allow-licenses:.*MPL/);
        // Every per-package exemption is either Vitest's bundler (npm) or a pinned line of a CI-only Python tool (pypi):
        // the certificate linter, or reuse and its GPL dependency (workflow lint). Nothing that ships.
        const pinned = `${readText('scripts', 'data', 'lint-python-requirements.txt')}\n${readText('scripts', 'data', 'reuse-requirements.txt')}`;
        for (const name of ['reuse', 'python-debian']) expect(review).toContain(`pkg:pypi/${name}`);
        // One more npm name: caniuse-lite, in the lockfile of the fuzzing engine only (never in the package's).
        const engineLock = readText('.clusterfuzzlite', 'engine', 'package-lock.json');
        const rootDeps = Object.keys((JSON.parse(readText('package.json')) as { devDependencies?: Record<string, string> }).devDependencies ?? {});
        for (const m of review.matchAll(/pkg:(npm|pypi)\/([a-z0-9-]+)/g)) {
            if (m[1] === 'npm' && m[2] === 'caniuse-lite') {
                expect(engineLock).toContain('"node_modules/caniuse-lite"');
                expect(rootDeps).not.toContain('caniuse-lite');
            } else if (m[1] === 'npm') expect(m[2], m[0]).toMatch(/^lightningcss/);
            else expect(pinned, m[0]).toMatch(new RegExp(`^${m[2] ?? ''}==`, 'mi'));
        }
        expect([...review.matchAll(/pkg:npm\/(lightningcss[a-z0-9-]*)/g)].map((m) => m[1]).every((p) => (p ?? '').startsWith('lightningcss'))).toBe(true);
    });

    it('audits the lockfile weekly with npm audit and a pinned OSV-Scanner', () => {
        const audit = readWorkflow('audit.yml');
        expect(audit).toMatch(/schedule:\s*\n\s*- cron:/);
        expect(audit).toMatch(/run: npm audit --audit-level=high/);
        expect(audit).toMatch(/go install github\.com\/google\/osv-scanner\/v2\/cmd\/osv-scanner@v\d+\.\d+\.\d+\n/);
    });

    it('carries the contributor defaults and holds Dependabot back seven days', () => {
        expect(readText('.npmrc')).toBe('ignore-scripts=true\nfund=false\naudit-level=high\nengine-strict=true\n');
        expect(readText('.node-version').trim()).toBe(readText('.nvmrc').trim());
        expect(readText('.gitattributes')).toMatch(/^\* text=auto eol=lf$/m);
        const blocks = readText('.github', 'dependabot.yml').split(/^ {2}- package-ecosystem: /m).slice(1);
        // npm twice: the package, and the fuzzing engine pinned under .clusterfuzzlite/engine; docker: its base image.
        expect(blocks.map((b) => b.split('\n')[0]?.trim()).sort()).toEqual(['docker', 'github-actions', 'npm', 'npm']);
        for (const block of blocks) expect(Number(/cooldown:\s*\n\s+default-days: (\d+)/.exec(block)?.[1])).toBeGreaterThanOrEqual(7);
        expect(blocks.find((b) => b.startsWith('docker'))).toMatch(/directory: \/\.clusterfuzzlite\s*$/m);
        expect(blocks.some((b) => b.startsWith('npm') && /directory: \/\.clusterfuzzlite\/engine\s*$/m.test(b))).toBe(true);
    });

    it('declares one runtime dependency, public access with provenance, and a bin', () => {
        const pkg = JSON.parse(readText('package.json')) as Record<string, unknown>;
        expect(Object.keys(pkg['dependencies'] as object)).toEqual(['pkinative']);
        for (const field of ['peerDependencies', 'optionalDependencies', 'bundleDependencies', 'bundledDependencies']) expect(pkg[field], field).toBeUndefined();
        expect(pkg['publishConfig']).toEqual({ access: 'public', provenance: true });
        expect(pkg['bin']).toEqual({ pkinative: './dist/cli.cjs' });
        // A command-line tool with no programmatic entry point: require('pkinative-cli') must fail, not run the CLI.
        for (const field of ['main', 'module', 'exports', 'types']) expect(pkg[field], field).toBeUndefined();
    });
});

// ── The advisory workflows: mutation, fuzz, bench ────────────────────

describe('mutation.yml', () => {
    const mutation = readWorkflow('mutation.yml');
    /** The body of every `run: |` block of the workflow. */
    const runBlocks = [...mutation.matchAll(/^( +)run: \|\s*\n((?:\1 {2,}[^\n]*\n|\s*\n)+)/gm)].map((m) => m[2] ?? '');

    it('runs on pull requests and on demand, never on a schedule', () => {
        expect(mutation).toMatch(/^on:\s*\n\s+pull_request:\s*\n\s+branches: \[main, master\]\s*\n\s+workflow_dispatch:\s*\n\s+inputs:\s*\n\s+files:/m);
        expect(mutation).not.toMatch(/^\s+schedule:/m);
    });

    it('mutates exactly the src/ files the pull request adds or modifies', () => {
        // The checkout of a pull request is its merge commit: the first parent is the base branch.
        expect(mutation).toMatch(/^\s+fetch-depth: 2\s*$/m);
        expect(mutation).toContain("git diff --name-only --diff-filter=AMR HEAD^1 HEAD -- 'src/*.ts' 'src/**/*.ts'");
        expect(mutation).toContain('npx tsx scripts/mutate.ts --files "${FILES}"');
        expect(mutation).toMatch(/if: github\.event_name != 'pull_request' \|\| steps\.select\.outputs\.files != ''/);
    });

    it('passes the event and the dispatch input through the environment, never into a script', () => {
        expect(runBlocks.length).toBeGreaterThanOrEqual(2);
        for (const block of runBlocks) expect(block, block).not.toContain('${{');
        expect(mutation).toMatch(/^\s+EVENT_NAME: \$\{\{ github\.event_name \}\}\s*$/m);
        expect(mutation).toMatch(/^\s+INPUT_FILES: \$\{\{ inputs\.files \}\}\s*$/m);
    });
});

describe('fuzz.yml and .clusterfuzzlite/', () => {
    const fuzz = readWorkflow('fuzz.yml');

    it('builds and runs the targets with ClusterFuzzLite: five minutes a pull request, thirty a week', () => {
        expect([...jobSteps(fuzz).keys()]).toEqual(['code-change', 'batch']);
        expect(jobBody(fuzz, 'code-change')).toMatch(/if: github\.event_name == 'pull_request'/);
        expect(jobBody(fuzz, 'code-change')).toMatch(/fuzz-seconds: 300\s*\n\s+mode: code-change/);
        expect(jobBody(fuzz, 'batch')).toMatch(/fuzz-seconds: 1800\s*\n\s+mode: batch/);
        expect(fuzz).toMatch(/schedule:\s*\n(?:\s*#[^\n]*\n)*\s*- cron:/);
        for (const m of fuzz.matchAll(/uses: (google\/clusterfuzzlite\/actions\/[a-z_]+)@[0-9a-f]{40} # v1$/gm)) expect(m[1]).toMatch(/build_fuzzers|run_fuzzers/);
        // security-events: write on the one job that uploads a SARIF, nowhere else.
        expect([...fuzz.matchAll(/security-events: write/g)]).toHaveLength(1);
        expect(jobBody(fuzz, 'code-change')).toMatch(/output-sarif: true/);
    });

    it('keeps Jazzer.js out of the manifest: an isolated package with one exact version and its own lockfile, a base image pinned by digest', () => {
        const engine = JSON.parse(readText('.clusterfuzzlite', 'engine', 'package.json')) as { private?: boolean; dependencies?: Record<string, string> };
        expect(engine.private).toBe(true);
        expect(Object.entries(engine.dependencies ?? {})).toEqual([['@jazzer.js/core', expect.stringMatching(/^\d+\.\d+\.\d+$/)]]);
        expect(existsSync(join(ROOT, '.clusterfuzzlite', 'engine', 'package-lock.json'))).toBe(true);
        const pkg = JSON.parse(readText('package.json')) as { devDependencies?: Record<string, string> };
        expect(Object.keys(pkg.devDependencies ?? {}).some((d) => d.startsWith('@jazzer.js'))).toBe(false);
        expect(readText('.clusterfuzzlite', 'Dockerfile')).toMatch(/^FROM gcr\.io\/oss-fuzz-base\/base-builder-javascript:ubuntu-24-04@sha256:[0-9a-f]{64}$/m);
        expect(readText('.clusterfuzzlite', 'project.yaml')).toMatch(/^language: javascript$[\s\S]*^base_os_version: ubuntu-24-04$/m);
        const build = readText('.clusterfuzzlite', 'build.sh');
        expect(build).toContain('npm ci --ignore-scripts');
        expect(build).toContain('(cd .clusterfuzzlite/engine && npm ci --ignore-scripts)');
        // The base image ships Node.js 20, below `engines`: the strict engine check of .npmrc is lifted
        // for the image's own install, and nowhere else (no workflow, no other script).
        expect(build.match(/--engine-strict=false/g)).toHaveLength(1);
        expect(build).toMatch(/^npm ci --ignore-scripts --engine-strict=false$/m);
        expect(build).toContain("target: 'node20'");
        for (const f of readdirSync(WORKFLOWS)) expect(readWorkflow(f), f).not.toContain('engine-strict=false');
    });
});

describe('bench.yml', () => {
    it('times the cold start of the BUILT CLI weekly, without a benchmark dependency', () => {
        const bench = readWorkflow('bench.yml');
        expect(bench).toMatch(/^on:\s*\n\s+schedule:\s*\n\s+(?:#[^\n]*\n\s+)*- cron: '[^']+'\s*\n\s+workflow_dispatch:\s*$/m);
        expect(bench.indexOf('run: npm run build')).toBeLessThan(bench.indexOf('"dist/cli.cjs"'));
        expect(bench).toContain('["--version"]');
        expect(bench).toContain('["cert", "inspect", "tests/fixtures/pki/root.crt.pem", "--json"]');
        expect(bench).toMatch(/if \(r\.status !== 0\) throw/);
        expect(bench).not.toMatch(/npm (?:install|i) |npx (?!tsx)/);
    });
});
