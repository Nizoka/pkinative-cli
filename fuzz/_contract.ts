/**
 * pkinative-cli — the contract every fuzz target holds
 * ====================================================
 * The CLI's own parsers (argv, the configuration file, `--fields`, the
 * ADR 0018 wire form, the PEM/DER sniffing) refuse hostile input with a
 * `CliError` of a stable class, never with anything else: the process
 * contract of docs/AGENT_CONTRACT.md promises an `E_*` class, and
 * `E_RUNTIME` is the class of "a defect we did not foresee". So a
 * `CliError` other than `E_RUNTIME` is a result, and every other throw — a
 * `TypeError`, a `RangeError` from a runaway recursion, an `E_RUNTIME` — is
 * a finding the fuzzer reports.
 *
 * The targets are TypeScript that imports `src/` directly: ClusterFuzzLite
 * bundles each one with esbuild into `dist/fuzz/<target>.js`
 * (.clusterfuzzlite/build.sh), and tests/tools/fuzz-targets.test.ts runs the
 * same files against `src/` on every gate run (ADR 0008).
 *
 * @module fuzz/_contract
 */

import { CliError, ErrorCode } from '../src/utils/error.js';

/** Run `body`; a refusal with a stable class is a result, anything else is rethrown. */
export function refusalOnly(body: () => void): void {
    try {
        body();
    } catch (error) {
        if (error instanceof CliError && error.code !== ErrorCode.RUNTIME) return;
        throw error;
    }
}

/** A fuzz finding: an invariant of the parser that a refusal cannot excuse. */
export class InvariantError extends Error {
    constructor(message: string) {
        super(`pkinative-cli fuzz: ${message}`);
        this.name = 'InvariantError';
    }
}

/** Throw an InvariantError when `holds` is false. */
export function invariant(holds: boolean, message: string): void {
    if (!holds) throw new InvariantError(message);
}

/** Object.prototype carries no enumerable or own key a parser could have planted. */
export function assertPrototypeClean(): void {
    invariant(Object.getOwnPropertyNames(Object.prototype).every((k) => PROTOTYPE_KEYS.has(k)), 'Object.prototype gained a property');
}

const PROTOTYPE_KEYS: ReadonlySet<string> = new Set(Object.getOwnPropertyNames(Object.prototype));

const decoder = new TextDecoder('utf-8', { fatal: false });

/** The fuzzer's bytes as text: lone surrogates and overlong sequences become U+FFFD, as a real file's do. */
export function text(data: Uint8Array): string {
    return decoder.decode(data);
}
