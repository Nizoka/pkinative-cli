/**
 * pkinative-cli — fuzz target: the `--fields` projection
 * ======================================================
 * The bytes up to the first NUL are a `--fields` list; the rest is a JSON
 * report (or, when it is not JSON, a string placed inside a fixed report,
 * so the paths still have something to walk). `parseFieldList`,
 * `selectFields` and `serializeJson` are pure data: they never refuse, so
 * here ANY throw is a finding, a `CliError` included.
 *
 * Invariants: the projection never reaches Object.prototype (a path of
 * `__proto__` or `constructor` selects nothing and plants nothing), a
 * top-level key of the result is the first segment of a requested path,
 * and the result serialises to JSON that reads back to the same text.
 *
 * @module fuzz/projection
 */

import { parseFieldList, selectFields, serializeJson } from '../src/utils/projection.js';
import { assertPrototypeClean, invariant, text } from './_contract.js';

/** The `--fields` list and the report the bytes stand for. */
export function caseOf(data: Uint8Array): { readonly fields: string; readonly report: unknown } {
    const nul = data.indexOf(0);
    const fields = text(nul === -1 ? data : data.subarray(0, nul));
    const body = nul === -1 ? '' : text(data.subarray(nul + 1));
    let report: unknown;
    try {
        report = JSON.parse(body);
    } catch {
        report = { subject: { commonName: body }, extensions: [{ oid: '2.5.29.19', value: body }, { oid: body }], list: [[body]], n: 1 };
    }
    return { fields, report };
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export function fuzz(data: Uint8Array): void {
    const { fields, report } = caseOf(data);
    const paths = parseFieldList(fields);
    invariant(paths.every((p) => p !== '' && p === p.trim()), 'parseFieldList kept an empty or untrimmed path');
    const result = selectFields(report, paths);
    if (result !== null && typeof result === 'object' && !Array.isArray(result)) {
        const heads = new Set(paths.map((p) => p.split('.').map((s) => s.trim()).find((s) => s !== '')));
        for (const key of Object.keys(result)) invariant(heads.has(key), `the projection holds "${key}", which no path names`);
    }
    for (const pretty of [false, true]) {
        const json = serializeJson(result, pretty);
        invariant(serializeJson(JSON.parse(json) as unknown, pretty) === json, 'the projected report does not read back to the same JSON');
    }
    assertPrototypeClean();
}

export default fuzz;
