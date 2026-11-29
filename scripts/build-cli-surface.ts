// Writes docs/assets/surface.json (scripts/lib/cli-surface.ts), the release's
// command surface in the engine's satellite surface contract. release-prepare
// runs it with the release date and the previous version; run it by hand after
// a change to the surface, and verify-docs (surface-sync) says when to.
//   npx tsx scripts/build-cli-surface.ts [--date YYYY-MM-DD] [--previous X.Y.Z]
// Without --date or --previous, the committed file's values are kept.

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { computeSurface, ledgerOf, serialiseSurface, SURFACE_PATH, type SurfaceInputs } from './lib/cli-surface.ts';

const ROOT = resolve(import.meta.dirname, '..');

/** The surface a tag committed, or null when the tag or its file is missing. */
export function surfaceAt(tag: string, root = ROOT): SurfaceInputs['previousSurface'] {
    try {
        return JSON.parse(execFileSync('git', ['show', `${tag}:${SURFACE_PATH}`], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })) as SurfaceInputs['previousSurface'];
    } catch {
        return null;
    }
}

export function buildSurface(options: { date?: string; previous?: string }, root = ROOT): string {
    const read = (p: string): string => readFileSync(join(root, p), 'utf8');
    const committed = existsSync(join(root, SURFACE_PATH)) ? (JSON.parse(read(SURFACE_PATH)) as { releasedOn: string; previous: string | null }) : null;
    const pkg = JSON.parse(read('package.json')) as { version: string; engines: { node: string } };
    const note = `release-notes/v${pkg.version}.md`;
    const previousVersion = options.previous ?? committed?.previous ?? null;
    const previousSurface = previousVersion === null ? null : surfaceAt(`v${previousVersion}`, root);
    return serialiseSurface(computeSurface({
        releasedOn: options.date ?? committed?.releasedOn ?? new Date().toISOString().slice(0, 10),
        // The contract: a release whose predecessor committed no surface is a first one.
        previous: previousSurface === null ? null : previousVersion,
        previousSurface,
        ledger: existsSync(join(root, note)) ? ledgerOf(read(note)) : [],
        node: pkg.engines.node,
    }));
}

export function writeSurface(options: { date?: string; previous?: string }, root = ROOT): void {
    mkdirSync(dirname(join(root, SURFACE_PATH)), { recursive: true });
    writeFileSync(join(root, SURFACE_PATH), buildSurface(options, root));
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename)) {
    const at = (flag: string): string | undefined => {
        const i = process.argv.indexOf(flag);
        return i === -1 ? undefined : process.argv[i + 1];
    };
    const date = at('--date');
    const previous = at('--previous');
    writeSurface({ ...(date !== undefined ? { date } : {}), ...(previous !== undefined ? { previous } : {}) });
    process.stdout.write(`wrote ${SURFACE_PATH}\n`);
}
