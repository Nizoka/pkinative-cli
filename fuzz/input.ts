/**
 * pkinative-cli — fuzz target: input sniffing and the hex codec
 * =============================================================
 * pkinative does no I/O and has no PEM-to-object shortcut, so the CLI owns
 * the decision "PEM text or DER bytes" (`looksLikePem`, src/utils/pki-input.ts:
 * an optional UTF-8 BOM and whitespace, then `-----BEGIN `), and the hex
 * codec its reports and `--serial`-style values go through
 * (`toHex`/`fromHex`, src/utils/wire.ts). Both are pure and never refuse,
 * so any throw is a finding.
 *
 * Invariants: `looksLikePem` agrees with an independent reading of the
 * same rule over the latin1 text of the bytes; `fromHex(toHex(b))` is `b`;
 * and what `fromHex` accepts of the bytes as text writes back, through
 * `toHex`, to its own digits in lower case.
 *
 * @module fuzz/input
 */

import { looksLikePem } from '../src/utils/pki-input.js';
import { fromHex, toHex } from '../src/utils/wire.js';
import { invariant, text } from './_contract.js';

/** The rule, read differently: a regular expression over latin1 text, where every byte is one character. */
export function looksLikePemReference(bytes: Uint8Array): boolean {
    return /^(?:\xEF\xBB\xBF)?[ \t\r\n]*-----BEGIN /.test(Buffer.from(bytes).toString('latin1'));
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export function fuzz(data: Uint8Array): void {
    const bytes = new Uint8Array(data);
    invariant(looksLikePem(bytes) === looksLikePemReference(bytes), 'looksLikePem disagrees with the reference reading of its rule');

    const hex = toHex(bytes);
    invariant(/^(?:[0-9a-f]{2})*$/.test(hex) && hex.length === 2 * bytes.length, 'toHex wrote something other than two lower-case digits per byte');
    const back = fromHex(hex);
    invariant(back !== undefined && back.length === bytes.length && back.every((b, k) => b === bytes[k]), 'fromHex(toHex(bytes)) lost bytes');

    const typed = text(bytes);
    const parsed = fromHex(typed);
    if (parsed !== undefined) {
        const digits = typed.trim().replace(/^0x/i, '').replace(/[\s:]/g, '').toLowerCase();
        invariant(toHex(parsed) === digits, 'fromHex accepted text that does not write back to its own digits');
    }
}

export default fuzz;
