import { createRequire } from 'node:module';
import pkg from '../../package.json' with { type: 'json' };

/** The CLI's own version, inlined at build time from package.json. */
export const CLI_VERSION: string = pkg.version;
export const CLI_NAME: string = pkg.name;
/** The engine minor the CLI is built for and whose registries it vendors: the floor of its ^pin. */
export const ENGINE_MINIMUM: string = pkg.dependencies.pkinative.replace(/^\^/, '');

let cachedEngine: string | undefined;

/**
 * The installed pkinative version, read through its exports map
 * (`pkinative/package.json`) without loading the engine.
 */
export function engineVersion(resolve: (id: string) => unknown = createRequire(import.meta.url)): string {
    if (cachedEngine !== undefined) return cachedEngine;
    try {
        const engine = resolve('pkinative/package.json') as { version?: unknown };
        cachedEngine = typeof engine.version === 'string' ? engine.version : 'unknown';
    } catch {
        cachedEngine = 'unknown';
    }
    return cachedEngine;
}

/** Test hook: forget the cached engine version. */
export function resetEngineVersionCache(): void {
    cachedEngine = undefined;
}

/** The running Node.js version (a function, so tests can probe both sides of the floor). */
export function nodeVersion(): string {
    return process.versions.node;
}
