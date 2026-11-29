/**
 * pkinative-cli — fuzz target: argv, as src/cli.ts reads it before any I/O
 * =======================================================================
 * The bytes are a command line: UTF-8 tokens separated by NUL. The target
 * walks the same path `run()` walks up to the configuration file —
 * `parseArgs` with the registry's booleans, `firstPositionalIndex` to
 * locate the command, the subcommand, then every registry rule: unknown
 * flags, aliases, single values, operands — and parses the global options
 * (`--at`, the 22 limit flags, `--pem-mode`, `--fields`,
 * `--max-content-size`). It stops there: a handler reads files and writes
 * them, which a fuzzer must never do.
 *
 * Invariants beyond the contract of fuzz/_contract.ts: the flag record
 * never has a prototype or a key that reaches one, every positional is a
 * token of argv in order, and after the registry checks every flag left is
 * one the invocation declares.
 *
 * @module fuzz/argv
 */

import { aliasedFlags, booleanFlags, findCommand, knownFlags, operandRule, repeatableFlags } from '../src/commands/registry.js';
import { parseGlobalOptions } from '../src/context.js';
import { assertKnownFlags, assertOperands, assertSingleValues, canonicaliseAliases, firstPositionalIndex, parseArgs, type ParsedArgs } from '../src/utils/args.js';
import { assertPrototypeClean, invariant, refusalOnly, text } from './_contract.js';

const BOOLEANS = booleanFlags();

/** The command line the bytes stand for. */
export function argvOf(data: Uint8Array): string[] {
    const line = text(data);
    return line === '' ? [] : line.split('\0');
}

function checkParsed(parsed: ParsedArgs, argv: readonly string[]): void {
    invariant(Object.getPrototypeOf(parsed.flags) === null, 'the flag record has a prototype');
    for (const key of ['__proto__', 'constructor', 'prototype']) invariant(!Object.hasOwn(parsed.flags, key), `the flag record holds "${key}"`);
    // Positionals are argv tokens, in argv order.
    let at = 0;
    for (const p of parsed.positionals) {
        while (at < argv.length && argv[at] !== p) at++;
        invariant(at < argv.length, 'a positional that argv does not hold, or out of order');
        at++;
    }
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export function fuzz(data: Uint8Array): void {
    const argv = argvOf(data);
    refusalOnly(() => {
        const top = parseArgs(argv, BOOLEANS);
        checkParsed(top, argv);
        const index = firstPositionalIndex(argv, BOOLEANS);
        if (index === -1) return;
        const spec = findCommand(argv[index] as string);
        if (spec === undefined) return;
        let args = parseArgs([...argv.slice(0, index), ...argv.slice(index + 1)], BOOLEANS);
        checkParsed(args, argv);
        let sub: string | undefined;
        if (spec.subcommands.length > 0) {
            sub = args.positionals[0];
            if (sub === undefined || !spec.subcommands.some((s) => s.name === sub)) return;
            args = { flags: args.flags, positionals: args.positionals.slice(1) };
        }
        const label = sub === undefined ? spec.name : `${spec.name} ${sub}`;
        const known = knownFlags(spec, sub);
        assertKnownFlags(args.flags, known, label);
        args = { flags: canonicaliseAliases(args.flags, aliasedFlags(spec, sub)), positionals: args.positionals };
        assertSingleValues(args.flags, repeatableFlags(spec, sub), label);
        assertOperands(args, operandRule(spec, sub), label);
        for (const name of Object.keys(args.flags)) invariant(known.has(name), `"${label}" kept the undeclared flag --${name}`);
        parseGlobalOptions(args, {});
    });
    assertPrototypeClean();
}

export default fuzz;
