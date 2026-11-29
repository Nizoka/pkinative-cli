// Adds tests/fixtures/pki/acert.der and acert.pem: a TEST-ONLY RFC 5755 v2
// attribute certificate. OpenSSL has no command that issues one, so this
// script writes the DER by hand and signs it with node:crypto — it never
// imports pkinative or src/, so the fixture keeps a foreign provenance.
//
//   holder  baseCertificateID = leaf.crt (issuer "Test Intermediate CA", serial 0x1001)
//   issuer  v2Form, directoryName = "Test Ed25519 Root" (ed25519.crt), signed by ed25519.key.pem
//   one role attribute (urn:example:role:auditor), noRevAvail; 2026-01-01 .. 2046-01-01
//
// A second file, acert-profile.der (1.1.0 audit), is the same certificate with
// the role attribute given twice and serial 0x4002: RFC 5755 §4.2.7 allows each
// attribute type once, so a reader reports PKI_DIAG_AC_ATTRIBUTE_DUPLICATE.
//
// Ed25519 is deterministic: re-running writes the same bytes. Run ONCE, then
// pin the files in tests/fixtures/SHA256SUMS and add a PROVENANCE.md row.
//   npx tsx scripts/fixtures/make-acert.ts [dir]

import { createPrivateKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const DIR = process.argv[2] ?? 'tests/fixtures/pki';

function length(n: number): number[] {
    if (n < 0x80) return [n];
    const bytes: number[] = [];
    for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
    return [0x80 | bytes.length, ...bytes];
}
const tlv = (tag: number, ...content: readonly Uint8Array[]): Uint8Array => {
    const body = Buffer.concat(content);
    return Buffer.concat([Buffer.from([tag, ...length(body.length)]), body]);
};
const seq = (...c: readonly Uint8Array[]): Uint8Array => tlv(0x30, ...c);
const oid = (dotted: string): Uint8Array => {
    const [a, b, ...rest] = dotted.split('.').map(Number) as [number, number, ...number[]];
    const out = [40 * a + b];
    for (const arc of rest) {
        const chunk: number[] = [arc & 0x7f];
        for (let v = arc >> 7; v > 0; v >>= 7) chunk.unshift(0x80 | (v & 0x7f));
        out.push(...chunk);
    }
    return tlv(0x06, Buffer.from(out));
};
const ascii = (s: string): Uint8Array => Buffer.from(s, 'latin1');

/** The children of the TLV at `offset` (single-byte tags, definite lengths: the DER of a certificate). */
function children(der: Uint8Array, offset = 0): Uint8Array[] {
    const header = (at: number): [start: number, end: number] => {
        const first = der[at + 1] as number;
        if (first < 0x80) return [at + 2, at + 2 + first];
        let len = 0;
        for (let i = 0; i < (first & 0x7f); i++) len = (len << 8) | (der[at + 2 + i] as number);
        return [at + 2 + (first & 0x7f), at + 2 + (first & 0x7f) + len];
    };
    const [start, end] = header(offset);
    const out: Uint8Array[] = [];
    for (let at = start; at < end;) {
        const [, next] = header(at);
        out.push(der.subarray(at, next));
        at = next;
    }
    return out;
}
/** [serialNumber, issuer, subject] of a v3 certificate's tbsCertificate. */
function tbsFields(certDer: Uint8Array): { serial: Uint8Array; issuer: Uint8Array; subject: Uint8Array } {
    const tbs = children(certDer)[0] as Uint8Array;
    const f = children(tbs);
    return { serial: f[1] as Uint8Array, issuer: f[3] as Uint8Array, subject: f[5] as Uint8Array };
}

const leaf = tbsFields(readFileSync(join(DIR, 'leaf.crt.der')));
const root = tbsFields(readFileSync(join(DIR, 'ed25519.crt.der')));
const key = createPrivateKey(readFileSync(join(DIR, 'ed25519.key.pem')));
const directoryNames = (name: Uint8Array): Uint8Array => seq(tlv(0xa4, name));
const ed25519 = seq(oid('1.3.101.112'));

const role = seq(oid('2.5.4.72'), tlv(0x31, seq(tlv(0xa1, tlv(0x86, ascii('urn:example:role:auditor'))))));

/** One signed attribute certificate: only the serial number (0x40xx) and the attributes vary. */
function build(serial: number, attributes: readonly Uint8Array[]): Uint8Array {
    const tbs = seq(
        tlv(0x02, Buffer.from([0x01])),                                   // version v2
        seq(tlv(0xa0, directoryNames(leaf.issuer), leaf.serial)),         // holder: [0] IMPLICIT IssuerSerial
        tlv(0xa0, directoryNames(root.subject)),                          // issuer: v2Form [0] IMPLICIT V2Form
        ed25519,                                                          // signature
        tlv(0x02, Buffer.from([0x40, serial])),                           // serialNumber
        seq(tlv(0x18, ascii('20260101000000Z')), tlv(0x18, ascii('20460101000000Z'))),
        seq(...attributes),
        seq(seq(oid('2.5.29.56'), tlv(0x04, Buffer.from([0x05, 0x00])))), // noRevAvail, NULL
    );
    return seq(tbs, ed25519, tlv(0x03, Buffer.from([0x00]), sign(null, tbs, key)));
}

const der = build(0x01, [role]);
const profile = build(0x02, [role, role]);

const pem = `-----BEGIN ATTRIBUTE CERTIFICATE-----\n${Buffer.from(der).toString('base64').replace(/.{64}/g, '$&\n').replace(/\n?$/, '\n')}-----END ATTRIBUTE CERTIFICATE-----\n`;
for (const [name, bytes] of [['acert.der', der], ['acert.pem', Buffer.from(pem, 'latin1')], ['acert-profile.der', profile]] as const) {
    const path = join(DIR, name);
    // Created exclusively ('wx'), never checked then written: a file that appears
    // in between makes the write fail instead of being overwritten.
    let existing: Buffer | undefined;
    try {
        existing = readFileSync(path);
    } catch {
        existing = undefined;
    }
    if (existing === undefined) writeFileSync(path, bytes, { flag: 'wx' });
    else if (!existing.equals(Buffer.from(bytes))) {
        process.stderr.write(`make-acert: ${path} exists with other bytes; fixtures are never regenerated in place\n`);
        process.exit(1);
    }
}
process.stdout.write(`wrote ${DIR}/acert.der (${der.length} bytes), acert.pem and acert-profile.der (${profile.length} bytes)\n`);
