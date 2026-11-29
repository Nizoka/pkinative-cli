// The command surface of a pkinative-cli release as one file,
// docs/assets/surface.json, in the satellite surface contract of the engine
// (pkinative .claude/skills/satellite-align/surface-contract.md; read by its
// `npm run satellites:sync`, contract mode). Every count is the length of a
// list of the same name. Not to be confused with scripts/lib/surface.ts, the
// engine-export reach matrix, whose counts become `engineCoverage` here.
//
// Release-time facts are inputs, not derived: `releasedOn` (the day the tag is
// made, the --date of release-prepare), `previous` and the `delta` against the
// previous release's file. Everything else is recomputed from the sources, and
// the surface-sync rule of verify-docs holds the committed file to them.

import { manifest, SUBJECTS } from '../../src/commands/schema.ts';
import { COMMANDS, GLOBAL_FLAGS, commandNames, type FlagSpec } from '../../src/commands/registry.ts';
import { SHELLS } from '../../src/commands/completion.ts';
import { CONFIG_KEYS } from '../../src/utils/config.ts';
import { ERROR_CODES } from '../../src/utils/error.ts';
import { LIMIT_FLAG_NAMES } from '../../src/utils/limits.ts';
import { PKI_TO_CLI } from '../../src/utils/pkierr.ts';
import { CLI_VERSION, ENGINE_MINIMUM } from '../../src/utils/version.ts';
import { surfaceDocument } from './surface.ts';

export const SURFACE_PATH = 'docs/assets/surface.json';

/** The environment variables the CLI reads (tests/tools/cli-surface.test.ts holds the list to src/). */
export const ENV_VARS: readonly string[] = ['PKINATIVE_JSON', 'PKINATIVE_QUIET', 'PKINATIVE_DEBUG', 'PKINATIVE_PASSWORD'];

type Lists = Readonly<Record<string, readonly string[]>>;
interface Flag { readonly name: string; readonly alias?: string; readonly value?: string; readonly repeatable?: boolean }
interface ManifestInvocation { readonly name: string; readonly summary: string; readonly flags: readonly FlagSpec[]; readonly operands?: unknown }
interface ManifestCommand extends Partial<ManifestInvocation> { readonly name: string; readonly group: string; readonly summary: string; readonly subcommands?: readonly ManifestInvocation[] }
interface Manifest {
    readonly wire: object;
    readonly exitCodes: Readonly<Record<string, string>>;
    readonly errorCodes: readonly { code: string; meaning: string }[];
    readonly globalFlags: readonly FlagSpec[];
    readonly commands: readonly ManifestCommand[];
}

export interface SurfaceInputs {
    readonly releasedOn: string;
    readonly previous: string | null;
    /** The previous release's surface, for the delta; null for the first one. */
    readonly previousSurface: { readonly lists: Lists; readonly structured?: { readonly commands?: readonly ManifestCommand[] } } | null;
    /** The bullets of the release note's "## Downstream integration notes". */
    readonly ledger: readonly string[];
    readonly node: string;
}

const flagOf = (f: FlagSpec): Flag => ({ name: f.name, ...(f.alias === undefined ? {} : { alias: f.alias }), ...(f.value === undefined ? {} : { value: f.value }), ...(f.repeatable === true ? { repeatable: true } : {}) });
const invocationOf = (i: ManifestInvocation): object => ({ name: i.name, summary: i.summary, flags: i.flags.map(flagOf), ...(i.operands === undefined ? {} : { operands: i.operands }) });
const commandOf = (c: ManifestCommand): object => ({
    name: c.name,
    group: c.group,
    summary: c.summary,
    ...((c.subcommands ?? []).length === 0 ? { flags: (c.flags ?? []).map(flagOf), ...(c.operands === undefined ? {} : { operands: c.operands }) } : { subcommands: (c.subcommands ?? []).map(invocationOf) }),
});

/** Every invocation, "cert inspect" or "doctor", with its flags. */
function invocations(): { name: string; flags: readonly FlagSpec[] }[] {
    return COMMANDS.flatMap((c) => (c.subcommands.length === 0 ? [{ name: c.name, flags: c.flags }] : c.subcommands.map((s) => ({ name: `${c.name} ${s.name}`, flags: s.flags }))));
}

const unique = (xs: readonly string[]): string[] => [...new Set(xs)];

/** Items added and removed, per list and per `flags:<invocation>`. */
export function surfaceDelta(previous: SurfaceInputs['previousSurface'], lists: Lists, flagsOf: Readonly<Record<string, readonly string[]>>): Record<string, { added: string[]; removed: string[] }> {
    if (previous === null) return {};
    const diff = (before: readonly string[], after: readonly string[]): { added: string[]; removed: string[] } => ({ added: after.filter((x) => !before.includes(x)), removed: before.filter((x) => !after.includes(x)) });
    const out: Record<string, { added: string[]; removed: string[] }> = {};
    for (const [name, after] of Object.entries(lists)) {
        const d = diff(previous.lists[name] ?? [], after);
        if (d.added.length + d.removed.length > 0) out[name] = d;
    }
    const before: Record<string, string[]> = {};
    for (const c of previous.structured?.commands ?? []) {
        if ((c.subcommands ?? []).length === 0) before[c.name] = (c.flags ?? []).map((f) => f.name);
        for (const s of c.subcommands ?? []) before[`${c.name} ${s.name}`] = s.flags.map((f) => f.name);
    }
    for (const [invocation, after] of Object.entries(flagsOf)) {
        const prior = before[invocation];
        if (prior === undefined) continue;
        const d = diff(prior, after);
        if (d.added.length + d.removed.length > 0) out[`flags:${invocation}`] = d;
    }
    return out;
}

export function computeSurface(input: SurfaceInputs): object {
    const m = manifest() as Manifest;
    const all = invocations();
    const lists = {
        commands: [...commandNames()],
        invocations: all.map((i) => i.name),
        globalFlags: GLOBAL_FLAGS.map((f) => f.name),
        flags: unique(all.flatMap((i) => i.flags.map((f) => f.name))),
        errorClasses: [...ERROR_CODES],
        exitCodes: Object.keys(m.exitCodes),
        schemaSubjects: SUBJECTS.map((s) => s.name),
        pkiCodes: Object.keys(PKI_TO_CLI),
        limitFlags: [...LIMIT_FLAG_NAMES],
        configKeys: [...CONFIG_KEYS],
        envVars: [...ENV_VARS],
        completionShells: [...SHELLS],
    };
    const flagDefaults: Record<string, string> = {};
    for (const f of GLOBAL_FLAGS) if (f.default !== undefined) flagDefaults[`global.${f.name}`] = f.default;
    for (const i of all) for (const f of i.flags) if (f.default !== undefined) flagDefaults[`${i.name}.${f.name}`] = f.default;
    const counts: Record<string, number> = Object.fromEntries(Object.entries(lists).map(([k, v]) => [k, v.length]));
    counts['commandsWithoutSubcommands'] = COMMANDS.filter((c) => c.subcommands.length === 0).length;
    return {
        $schema: 'https://pkinative.dev/schema/surface/1.json',
        kind: 'satellite-surface',
        package: 'pkinative-cli',
        version: CLI_VERSION,
        previous: input.previous,
        releasedOn: input.releasedOn,
        engine: { pin: `^${ENGINE_MINIMUM}`, pinField: 'dependencies', minimum: ENGINE_MINIMUM },
        runtime: { node: input.node },
        lists,
        structured: {
            commands: m.commands.map(commandOf),
            globalFlags: m.globalFlags.map(flagOf),
            errorClasses: m.errorCodes.map(({ code, meaning }) => ({ code, meaning })),
            exitCodes: m.exitCodes,
            wire: m.wire,
            flagDefaults,
            pkinative: ENGINE_MINIMUM,
            offline: true,
        },
        counts,
        delta: surfaceDelta(input.previousSurface, lists, Object.fromEntries(all.map((i) => [i.name, i.flags.map((f) => f.name)]))),
        engineCoverage: (surfaceDocument() as { counts: object }).counts,
        ledger: input.ledger.map((summary, i) => ({ id: `C${i + 1}`, summary })),
        docs: {
            llms: 'https://raw.githubusercontent.com/Nizoka/pkinative-cli/main/llms.txt',
            agentContract: 'docs/AGENT_CONTRACT.md',
            knowledgeBase: 'docs/KNOWLEDGE_BASE.md',
        },
    };
}

/** The bullets of `## Downstream integration notes` in a release note, one line each. */
export function ledgerOf(releaseNote: string): string[] {
    const start = releaseNote.search(/^## Downstream integration notes$/m);
    if (start === -1) return [];
    const body = releaseNote.slice(start).split('\n').slice(1);
    const end = body.findIndex((l) => l.startsWith('## '));
    const out: string[] = [];
    for (const line of end === -1 ? body : body.slice(0, end)) {
        if (line.startsWith('- ')) out.push(line.slice(2).trim());
        else if (/^\s+\S/.test(line) && out.length > 0) out[out.length - 1] += ` ${line.trim()}`;
    }
    return out;
}

export const serialiseSurface = (surface: object): string => `${JSON.stringify(surface, null, 2)}\n`;

/**
 * The surface-sync rule: the committed file equals a fresh computation. The
 * release-time facts (releasedOn, previous, delta) are the committed file's own,
 * since a shallow CI checkout may not hold the previous tag to diff against.
 */
export function surfaceSyncFindings(committedText: string | null, releaseNote: string | null, node: string): string[] {
    const fix = 'run npx tsx scripts/build-cli-surface.ts';
    if (committedText === null) return [`${SURFACE_PATH} is missing: ${fix}`];
    const committed = JSON.parse(committedText) as { releasedOn: string; previous: string | null; delta: object };
    const fresh = { ...computeSurface({ releasedOn: committed.releasedOn, previous: committed.previous, previousSurface: null, ledger: releaseNote === null ? [] : ledgerOf(releaseNote), node }), delta: committed.delta };
    if (serialiseSurface(fresh) === committedText) return [];
    const a = JSON.parse(serialiseSurface(fresh)) as Record<string, unknown>;
    const b = JSON.parse(committedText) as Record<string, unknown>;
    const stale = Object.keys({ ...a, ...b }).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
    return [`${SURFACE_PATH} is stale (${stale.length > 0 ? stale.join(', ') : 'formatting'}): ${fix}`];
}
