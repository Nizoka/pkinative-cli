import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseAttributeCertificate, type AttributeCertificate } from 'pkinative';
import { renderAttributeCertificate } from '../../src/commands/acert.js';
import { cli, emptyDir, envelope, fixture, fixtureBytes } from '../helpers/io.js';

const ac = parseAttributeCertificate(fixtureBytes('acert.der'));

/** The end offset of the DER element at `offset` (definite lengths, single-byte tags). */
function elementEnd(der: Uint8Array, offset: number): number {
    const first = der[offset + 1] as number;
    if (first < 0x80) return offset + 2 + first;
    let length = 0;
    for (let i = 0; i < (first & 0x7f); i++) length = (length << 8) | (der[offset + 2 + i] as number);
    return offset + 2 + (first & 0x7f) + length;
}

describe('acert', () => {
    it('inspects an attribute certificate, PEM or DER', async () => {
        const r = await cli(['acert', 'inspect', fixture('acert.pem')]);
        expect(r.code).toBe(0);
        expect(r.stdout).toMatch(/^Attribute certificate \(RFC 5755\)\n {2}Serial: {6}4001\n/);
        expect(r.stdout).toContain('Holder:      certificate 1001 of DirName:CN=Test Intermediate CA');
        expect(r.stdout).toContain('Issuer:      CN=Test Ed25519 Root,O=pkinative-cli test,C=FR');
        expect(r.stdout).toContain('Not after:   2046-01-01T00:00:00.000Z');
        expect(r.stdout).toContain('    role [role]');
        expect(r.stdout).toContain('Extensions:  noRevAvail');
        const json = await cli(['acert', 'inspect', '--input', fixture('acert.der'), '--json']);
        expect(JSON.parse(json.stdout)).toMatchObject({ version: 2, serialNumber: { hex: '4001' }, attributes: [{ oid: '2.5.4.72', kind: 'role' }] });
        expect(envelope(json.stderr)).toMatchObject({ ok: true, command: 'acert inspect', diagnostics: [] });
        const summary = JSON.parse((await cli(['acert', 'inspect', fixture('acert.der'), '--json', '--summary'])).stdout);
        expect(summary).toEqual({ serialNumber: '4001', notBefore: 1767225600000, notAfter: 2398377600000, attributes: ['2.5.4.72'] });
    });

    it('refuses a certificate that is not an attribute certificate', async () => {
        const r = await cli(['acert', 'inspect', fixture('leaf.crt.der'), '--json']);
        expect(r.code).toBe(1);
        expect(envelope(r.stderr)).toMatchObject({ ok: false, error: { code: 'E_PARSE' } });
        const pem = await cli(['acert', 'inspect', fixture('leaf.crt.pem')]);
        expect(pem.code).toBe(1);
    });

    it('verifies the AC signature against its issuer', async () => {
        const ok = await cli(['acert', 'verify-signature', fixture('acert.der'), '--issuer', fixture('ed25519.crt.pem'), '--json']);
        expect(ok.code).toBe(0);
        expect(JSON.parse(ok.stdout)).toEqual({ valid: true });
        const text = await cli(['acert', 'verify-signature', fixture('acert.pem'), '--issuer', fixture('ed25519.crt.der'), '--allow-algorithm-mismatch']);
        expect(text.stdout).toContain('attribute certificate signature: valid');
        const bad = await cli(['acert', 'verify-signature', fixture('acert.der'), '--issuer', fixture('root.crt.pem'), '--json']);
        expect(bad.code).toBe(1);
        expect(JSON.parse(bad.stdout)).toEqual({ valid: false });
        expect(envelope(bad.stderr)).toMatchObject({ error: { code: 'E_VERIFY_FAILED' } });
    });

    it('refuses differing signature algorithm fields unless --allow-algorithm-mismatch', async () => {
        // The outer Ed25519 identifier with an explicit NULL: the same algorithm, so the
        // signature still verifies, but the field differs from acinfo.signature byte for byte.
        const der = fixtureBytes('acert.der');
        const tbsAt = 2 + ((der[1] as number) & 0x7f);
        const tbsEnd = elementEnd(der, tbsAt);
        const body = Buffer.concat([der.subarray(tbsAt, tbsEnd), Buffer.from('300706032b65700500', 'hex'), der.subarray(elementEnd(der, tbsEnd))]);
        const path = join(emptyDir(), 'mismatch.der');
        writeFileSync(path, Buffer.concat([Buffer.from([0x30, 0x82, body.length >> 8, body.length & 0xff]), body]));
        const argv = ['acert', 'verify-signature', path, '--issuer', fixture('ed25519.crt.pem'), '--json'];
        const refused = await cli(argv);
        expect(refused.code).toBe(1);
        expect(JSON.parse(refused.stdout)).toEqual({ valid: false });
        expect(envelope(refused.stderr)).toMatchObject({ error: { code: 'E_VERIFY_FAILED' }, diagnostics: [{ code: 'PKI_DIAG_SIGNATURE_ALGORITHM_MISMATCH' }] });
        const lifted = await cli([...argv, '--allow-algorithm-mismatch']);
        expect(lifted.code).toBe(0);
        expect(JSON.parse(lifted.stdout)).toEqual({ valid: true });
    });

    it('needs --issuer to verify, and a readable AC', async () => {
        const r = await cli(['acert', 'verify-signature', fixture('acert.der')]);
        expect(r.code).toBe(2);
        expect(r.stderr).toContain('needs --issuer');
        const dir = emptyDir();
        const broken = join(dir, 'broken.der');
        const bytes = fixtureBytes('acert.der').slice();
        bytes[bytes.length - 80] = (bytes[bytes.length - 80] as number) ^ 0xff;
        writeFileSync(broken, bytes);
        const tampered = await cli(['acert', 'verify-signature', broken, '--issuer', fixture('ed25519.crt.pem')]);
        expect(tampered.code).toBe(1);
    });

    it('renders every holder and issuer form and an unknown attribute', () => {
        const unknown = { kind: 'unknown', oid: '1.2.3.4', values: [new Uint8Array([5, 0])], der: new Uint8Array() };
        const variants: [AttributeCertificate, RegExp][] = [
            [{ ...ac, holder: { ...ac.holder, baseCertificateId: undefined, entityName: [] } }, /Holder: {6}\(none\)/],
            [{ ...ac, holder: { ...ac.holder, baseCertificateId: undefined, entityName: undefined, objectDigestInfo: {} as never } }, /Holder: {6}object digest/],
            [{ ...ac, holder: { ...ac.holder, baseCertificateId: undefined, entityName: undefined, objectDigestInfo: undefined } }, /Holder: {6}\(empty\)/],
            [{ ...ac, issuer: { ...ac.issuer, name: undefined } }, /Issuer: {6}DirName:CN=Test Ed25519 Root/],
            [{ ...ac, issuer: { ...ac.issuer, name: undefined, issuerName: undefined } }, /Issuer: {6}\(v2Form\)/],
            [{ ...ac, attributes: [unknown as never, { ...unknown, values: [] } as never], extensions: [] }, /1\.2\.3\.4 \(1 value\)\n {4}1\.2\.3\.4 \(0 values\)\n {2}Extensions: {2}\(none\)/],
        ];
        for (const [variant, expected] of variants) expect(renderAttributeCertificate(variant)).toMatch(expected);
    });
});
