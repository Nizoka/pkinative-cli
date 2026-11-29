// The npm registry against package.json. Not a verify-docs rule on purpose:
// those are offline and deterministic, and this answer changes without a
// commit. Run weekly by the npm-drift job of .github/workflows/docs.yml
// (anonymous: `npm view` needs no token). Adapted from pkinative's
// scripts/check-npm-drift.ts.
//
// The registry must hold: the name (an unreserved name can be taken); no 0.x
// version but the hand-published 0.0.1 name reservation, under any dist-tag;
// and `latest` equal to package.json's version. Behind it: the release is
// tagged but not published (in flight, or forgotten). Ahead of it: something
// was published that main does not describe.
//
// The GitHub release of package.json's version must exist, be published,
// carry the six files the attest job of publish.yml attaches (the tarball,
// the three SBOMs, the Sigstore bundle and SHA256SUMS) and serve the tarball
// at its public download URL (decideReleaseAssets). The registry is satisfied
// by a release that carries nothing: pkinative's 1.0.0 publish run was green
// and its release was empty (pkinative #14). Anonymous as well: the public
// GitHub API and the download URL need no token.
//   npx tsx scripts/check-npm-drift.ts [--json]
// Exit: 0 in agreement; 1 drift; 2 the registry, the GitHub release or
// package.json could not be read.

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { npm } from './lib/npm.ts';

export const PACKAGE = 'pkinative-cli';
/** The name reservation, published by hand so Trusted Publishing could be configured. */
export const PLACEHOLDER = '0.0.1';

export type RegistryState =
    | { readonly found: false }
    | { readonly found: true; readonly distTags: Readonly<Record<string, string>>; readonly versions: readonly string[] };

const parts = (v: string): number[] => v.split(/[.-]/).slice(0, 3).map(Number);
function compare(a: string, b: string): number {
    const [pa, pb] = [parts(a), parts(b)];
    for (let i = 0; i < 3; i++) {
        const d = (pa[i] ?? 0) - (pb[i] ?? 0);
        if (d !== 0) return d;
    }
    return 0;
}

/** Every problem with the registry for package.json at `version`; empty when they agree. */
export function decideNpmDrift(version: string, registry: RegistryState): string[] {
    if (!registry.found) return [`${PACKAGE} is not on the registry at all — the name is unreserved and can be taken`];
    const out: string[] = [];
    const latest = registry.distTags['latest'] ?? null;
    const preOne = registry.versions.filter((v) => parts(v)[0] === 0 && v !== PLACEHOLDER);
    if (preOne.length > 0) out.push(`pre-1.0 version(s) ${preOne.join(', ')} reached npm — publish.yml refuses every 0.x version; deprecate them and find how they were published`);
    for (const [tag, v] of Object.entries(registry.distTags)) {
        if (!registry.versions.includes(v)) out.push(`dist-tag ${tag} points at ${v}, which the registry does not list`);
    }
    if (latest === null) out.push(`${PACKAGE} has no latest dist-tag; package.json says ${version}`);
    else if (compare(latest, version) < 0) out.push(`latest is ${latest} and package.json says ${version} — ${version} is not published yet (re-run once publish.yml has finished)`);
    else if (compare(latest, version) > 0) out.push(`latest is ${latest}, ahead of package.json's ${version} — something was published that main does not describe`);
    else if (latest !== version) out.push(`latest is ${latest}; package.json says ${version}`);
    return out;
}

// ── The GitHub release of package.json's version ─────────────────────

/** The repository whose releases carry the files (package.json `repository`). */
export const REPOSITORY = 'Nizoka/pkinative-cli';

/** The five files publish.yml attests and attaches, by suffix of `pkinative-cli-X.Y.Z`. */
export const RELEASE_ASSET_SUFFIXES: readonly string[] = ['.tgz', '.cdx.json', '.spdx.json', '.toolchain.cdx.json', '.sigstore.json'];

/** The sixth file: the SHA-256 of the five, in `sha256sum` format. */
export const RELEASE_CHECKSUMS = 'SHA256SUMS';

/** The six names the release of `version` carries, in the order publish.yml uploads them. */
export function releaseAssetNames(version: string): string[] {
    return [...RELEASE_ASSET_SUFFIXES.map((suffix) => `${PACKAGE}-${version}${suffix}`), RELEASE_CHECKSUMS];
}

/** The public URL of the attested tarball of `version`. */
export function releaseTarballUrl(version: string): string {
    return `https://github.com/${REPOSITORY}/releases/download/v${version}/${PACKAGE}-${version}.tgz`;
}

/** What GitHub said about the release tagged `v<version>`, reduced. */
export type ReleaseState =
    | { readonly found: false }
    | { readonly found: true; readonly draft: boolean; readonly assets: readonly string[]; readonly tarballStatus: number };

/**
 * Every problem with the GitHub release of package.json's version; empty
 * when it carries its six files and serves the tarball. A file the
 * maintainer added by hand is not a problem; a missing one is.
 */
export function decideReleaseAssets(version: string, release: ReleaseState): string[] {
    const tag = `v${version}`;
    if (!release.found) {
        return [`the GitHub release ${tag} does not exist — package.json says ${version} (if its release is in flight, re-run once publish.yml has finished; otherwise the release was deleted or never published)`];
    }
    const out: string[] = [];
    if (release.draft) out.push(`the GitHub release ${tag} is still a draft — publish.yml runs when a release is published, so nothing was built from it`);
    const missing = releaseAssetNames(version).filter((name) => !release.assets.includes(name));
    if (missing.length > 0) {
        out.push(`the GitHub release ${tag} does not carry ${missing.join(', ')} — the attest job of publish.yml attaches the six files; re-run it, or attach them by hand and say so in the release note`);
    }
    if (release.tarballStatus !== 200) out.push(`${releaseTarballUrl(version)} answers ${String(release.tarballStatus)}`);
    return out;
}

/**
 * The state from the GitHub API's answer for a release by tag, and the
 * status of the tarball URL. Throws when the API answered neither a release
 * nor a 404 — the caller turns that into exit 2, never into a verdict.
 */
export function parseRelease(apiStatus: number, apiBody: string, tarballStatus: number): ReleaseState {
    if (apiStatus === 404) return { found: false };
    if (apiStatus !== 200) throw new Error(`the GitHub API answered ${String(apiStatus)} for the release: ${apiBody.trim().split('\n')[0]?.slice(0, 200) ?? ''}`);
    const value = JSON.parse(apiBody) as { draft?: unknown; assets?: unknown };
    if (typeof value.draft !== 'boolean' || !Array.isArray(value.assets)) throw new Error('the GitHub API returned a release without `draft` or `assets`');
    const assets = (value.assets as Array<{ name?: unknown }>).map((a) => a.name).filter((n): n is string => typeof n === 'string');
    return { found: true, draft: value.draft, assets, tarballStatus };
}

/** Anonymous: the repository is public, and a token would only be one more thing to hold. */
async function queryRelease(version: string): Promise<ReleaseState> {
    // The version comes from a file of the repository and goes into two URLs of a fixed host.
    if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$/.test(version)) throw new Error(`${version} is not a version`);
    const headers = { 'User-Agent': 'check-npm-drift', Accept: 'application/vnd.github+json' };
    const api = await fetch(`https://api.github.com/repos/${REPOSITORY}/releases/tags/v${version}`, { headers, signal: AbortSignal.timeout(60_000) });
    const body = await api.text();
    if (api.status === 404) return parseRelease(404, body, 0);
    const tarball = await fetch(releaseTarballUrl(version), { method: 'HEAD', headers: { 'User-Agent': 'check-npm-drift' }, redirect: 'follow', signal: AbortSignal.timeout(60_000) });
    return parseRelease(api.status, body, tarball.status);
}

/** The state from `npm view --json`; throws when the answer is neither a package nor a 404. */
export function parseNpmView(stdout: string, stderr: string, status: number | null): RegistryState {
    if (status !== 0) {
        if (/\bE404\b/.test(stdout) || /\bE404\b/.test(stderr)) return { found: false };
        throw new Error(`npm view exited ${String(status)}: ${(stderr || stdout).trim().split('\n').slice(-3).join(' ')}`);
    }
    const value = JSON.parse(stdout) as { 'dist-tags'?: unknown; versions?: unknown };
    const tags = value['dist-tags'];
    if (typeof tags !== 'object' || tags === null) throw new Error('npm view returned no dist-tags');
    // npm prints a single version as a string, several as an array.
    const versions = typeof value.versions === 'string' ? [value.versions] : Array.isArray(value.versions) ? value.versions.filter((v): v is string => typeof v === 'string') : [];
    const distTags: Record<string, string> = {};
    for (const [k, v] of Object.entries(tags)) if (typeof v === 'string') distTags[k] = v;
    return { found: true, distTags, versions };
}

async function main(argv: readonly string[]): Promise<number> {
    if (argv.some((a) => a !== '--json')) {
        process.stderr.write('usage: npx tsx scripts/check-npm-drift.ts [--json]\n');
        return 2;
    }
    const root = resolve(import.meta.dirname, '..');
    let version: string;
    let registry: RegistryState;
    try {
        version = (JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string }).version;
        const r = npm(['view', PACKAGE, 'dist-tags', 'versions', '--json'], root);
        registry = parseNpmView(r.stdout, r.stderr, r.status);
    } catch (err) {
        process.stderr.write(`check-npm-drift: ${(err as Error).message}\n`);
        return 2;
    }
    const problems = decideNpmDrift(version, registry);
    let release: ReleaseState;
    try {
        release = await queryRelease(version);
    } catch (err) {
        process.stderr.write(`check-npm-drift: the GitHub release could not be read — ${(err as Error).message}\n`);
        return 2;
    }
    problems.push(...decideReleaseAssets(version, release));
    if (argv.includes('--json')) {
        process.stdout.write(`${JSON.stringify({ ok: problems.length === 0, version, registry, release, problems }, null, 2)}\n`);
    } else {
        for (const p of problems) process.stdout.write(`drift: ${p}\n`);
        const seen = registry.found ? `latest ${registry.distTags['latest'] ?? '—'}, ${registry.versions.length} version(s)` : 'absent';
        const carried = release.found ? `${String(release.assets.length)} file(s)` : 'absent';
        process.stdout.write(`check-npm-drift: package.json ${version}, registry ${seen}, release v${version} ${carried} — ${problems.length === 0 ? 'in agreement' : `${problems.length} problem(s)`}\n`);
    }
    return problems.length === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename)) {
    process.exitCode = await main(process.argv.slice(2));
}
