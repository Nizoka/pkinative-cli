/**
 * pkinative-cli — fuzz target: the ADR 0018 wire form (`toWire`)
 * ==============================================================
 * Engine results are frozen JavaScript values JSON.stringify refuses
 * (bigint) or misprints (Uint8Array, Map, NaN); `toWire` is the one place
 * that turns them into JSON. The bytes are a small stack program that
 * builds such a value — bigints, byte arrays, numbers from raw IEEE-754
 * bits (NaN, ±Infinity, -0), strings, undefined, symbols, functions,
 * arrays, objects with hostile keys (`__proto__`, `constructor`), Maps,
 * Sets, Errors with and without a code, Dates, other typed arrays — and,
 * on one opcode, a cycle.
 *
 * Invariants: an acyclic value converts without throwing, to a value made
 * only of JSON types (finite numbers), whose JSON text reads back to the
 * same text and does not depend on the run; a cyclic value is refused with
 * exactly the `toWire: cyclic value` TypeError, and nothing else.
 *
 * @module fuzz/wire
 */

import { toWire, type Wire } from '../src/utils/wire.js';
import { assertPrototypeClean, invariant, text } from './_contract.js';

// No 'toString': a Map key is written with String(key) by design, and an
// object whose own toString is not a function is not a value an engine returns.
const KEYS = ['a', 'b', '__proto__', 'constructor', 'valueOf', '0', '', 'code'];

/** The value the bytes build, and whether the program closed a cycle. */
export function valueOf(data: Uint8Array): { readonly value: unknown; readonly cyclic: boolean } {
    const stack: unknown[] = [];
    let cyclic = false;
    let i = 0;
    const byte = (): number => data[i++] ?? 0;
    const take = (n: number): Uint8Array => { const out = data.slice(i, i + n); i += n; return out; };
    const pop = (n: number): unknown[] => stack.splice(Math.max(0, stack.length - n));
    while (i < data.length && stack.length < 256) {
        const op = byte() % 18;
        switch (op) {
            case 0: { const b = take(8); const v = new DataView(new ArrayBuffer(8)); b.forEach((x, k) => v.setUint8(k, x)); stack.push(v.getBigInt64(0)); break; }
            case 1: stack.push(take(byte() % 33)); break;
            case 2: { const b = take(8); const v = new DataView(new ArrayBuffer(8)); b.forEach((x, k) => v.setUint8(k, x)); stack.push(v.getFloat64(0)); break; }
            case 3: stack.push(text(take(byte() % 33))); break;
            case 4: stack.push(byte() % 2 === 0); break;
            case 5: stack.push(null); break;
            case 6: stack.push(undefined); break;
            case 7: stack.push(Symbol('fuzz')); break;
            case 8: stack.push(() => undefined); break;
            case 9: stack.push(pop(byte() % 8)); break;
            case 10: {
                const o: Record<string, unknown> = {};
                // defineProperty: an OWN `__proto__` key, as JSON.parse makes one, never the setter.
                for (const v of pop(byte() % 8)) Object.defineProperty(o, KEYS[byte() % KEYS.length] as string, { value: v, enumerable: true, configurable: true, writable: true });
                stack.push(o);
                break;
            }
            case 11: {
                // Keys as the engine's Maps have them: strings and numbers (String(key) writes them).
                const m = new Map<unknown, unknown>();
                for (const v of pop(byte() % 8)) { const b = byte(); m.set(b % 2 === 0 ? KEYS[b % KEYS.length] : b, v); }
                stack.push(m);
                break;
            }
            case 12: stack.push(new Set(pop(byte() % 8))); break;
            case 13: { const e = new Error(text(take(byte() % 17))); if (byte() % 2 === 0) Object.assign(e, { code: 'PKI_FUZZ' }); stack.push(e); break; }
            case 14: stack.push(new Date(Number(byte()) * 1e9)); break;
            case 15: { const b = take(2 * (byte() % 8)); stack.push(new Uint16Array(b.buffer.slice(0, b.length - (b.length % 2)))); break; }
            case 16: stack.push(-0); break;
            case 17: {
                // Close a cycle through the newest container, if there is one.
                const top = stack[stack.length - 1];
                if (Array.isArray(top)) { top.push(top); cyclic = true; }
                else if (top !== null && typeof top === 'object' && !(top instanceof Uint8Array) && !(top instanceof Map) && !(top instanceof Set) && !(top instanceof Error) && !(top instanceof Date) && !(top instanceof Uint16Array)) {
                    (top as Record<string, unknown>)['self'] = top; cyclic = true;
                }
                break;
            }
        }
    }
    return { value: stack.length === 1 ? stack[0] : stack, cyclic };
}

// An OWN `__proto__` key of the input (a Map key, an object built by
// defineProperty or JSON.parse) stays a member of the output: `convert`
// defines each key (pkinative-cli 1.1.0), so every output object keeps
// Object.prototype, which isWire holds.
function isWire(value: unknown): value is Wire {
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
    if (typeof value === 'number') return Number.isFinite(value);
    if (Array.isArray(value)) return value.every(isWire);
    if (typeof value !== 'object' || ArrayBuffer.isView(value) || value instanceof Map || value instanceof Set) return false;
    if (Object.getPrototypeOf(value) !== Object.prototype) return false;
    return Object.values(value).every(isWire);
}

/**
 * @param data Bytes chosen by the fuzzer: the program.
 */
export function fuzz(data: Uint8Array): void {
    const { value, cyclic } = valueOf(data);
    let wire: Wire;
    try {
        wire = toWire(value);
    } catch (error) {
        // Only a cycle is refused, and only with the TypeError that names it.
        if (cyclic && error instanceof TypeError && error.message === 'toWire: cyclic value') return;
        throw error;
    }
    invariant(isWire(wire), 'toWire returned a value that is not made of JSON types');
    const json = JSON.stringify(wire);
    invariant(JSON.stringify(JSON.parse(json) as unknown) === json, 'the wire form does not read back to the same JSON');
    invariant(JSON.stringify(toWire(value)) === json, 'the wire form of one value differs between two runs');
    assertPrototypeClean();
}

export default fuzz;
