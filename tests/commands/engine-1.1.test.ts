// What pkinative 1.1.0 added, reached through the CLI: the two request readers,
// the post-quantum key kinds, ML-DSA verification where the host has it, and
// the refusal to sign with an ML-DSA key (the engine verifies, never signs).
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseOptions } from '../../src/context.js';
import { cli, emptyDir, envelope, fixture, fixtureBytes } from '../helpers/io.js';
import { makeCtx } from '../helpers/ctx.js';

describe('tsp inspect-request', () => {
    it('reads back a time-stamp request', async () => {
        const r = await cli(['tsp', 'inspect-request', fixture('content.tsq')]);
        expect(r.code).toBe(0);
        expect(r.stdout).toMatch(/^TimeStampReq \(RFC 3161 §2\.4\.1\)\n {2}Imprint: {4}sha256 b1a1c762/);
        expect(r.stdout).toContain('Nonce:      672214778591974456');
        expect(r.stdout).toContain('Cert req:   yes');
        const json = await cli(['tsp', 'inspect-request', '--input', fixture('content.tsq'), '--json']);
        expect(JSON.parse(json.stdout)).toMatchObject({ version: 1, nonce: '672214778591974456', certReq: true, extensions: [] });
        const summary = JSON.parse((await cli(['tsp', 'inspect-request', fixture('content.tsq'), '--json', '--summary'])).stdout);
        expect(summary).toEqual({ hashAlgorithm: '2.16.840.1.101.3.4.2.1', hashedMessage: 'b1a1c762480b580288e0737422f01130e824c8014422371ae571880dfc642533', nonce: '672214778591974456', certReq: true });
    });

    it('reads back the request tsp request wrote, policy and no nonce', async () => {
        const out = join(emptyDir(), 'req.tsq');
        const digest = 'ab'.repeat(32);
        expect((await cli(['tsp', 'request', '--digest', digest, '--policy', '1.2.3.4', '--no-cert-req', '-o', out])).code).toBe(0);
        const r = await cli(['tsp', 'inspect-request', out]);
        expect(r.stdout).toContain(`Imprint:    sha256 ${digest}`);
        expect(r.stdout).toContain('Policy:     1.2.3.4');
        expect(r.stdout).toContain('Nonce:      (none)');
        expect(r.stdout).toContain('Cert req:   no');
        const summary = JSON.parse((await cli(['tsp', 'inspect-request', out, '--json', '--summary'])).stdout);
        expect(summary).toEqual({ hashAlgorithm: '2.16.840.1.101.3.4.2.1', hashedMessage: digest, certReq: false });
    });

    it('refuses what is not a request', async () => {
        const r = await cli(['tsp', 'inspect-request', fixture('content.tsr'), '--json']);
        expect(r.code).toBe(1);
        expect(envelope(r.stderr)).toMatchObject({ ok: false, error: { code: 'E_PARSE' } });
    });
});

describe('ocsp inspect-request', () => {
    it('reads back an OCSP request with a nonce', async () => {
        const r = await cli(['ocsp', 'inspect-request', fixture('leaf.ocsp-req.der')]);
        expect(r.code).toBe(0);
        expect(r.stdout).toMatch(/^OCSP request \(RFC 6960 §4\.1\)\n {2}Requestor: {2}\(not named\)\n {2}Signed: {5}no\n/);
        expect(r.stdout).toContain('Nonce:      1538349c433373ed058c291909df5b3e');
        expect(r.stdout).toContain('serial 1001: sha256 name 64453235');
        const summary = JSON.parse((await cli(['ocsp', 'inspect-request', fixture('leaf.ocsp-req.der'), '--json', '--summary'])).stdout);
        expect(summary).toEqual({ serials: ['1001'], nonce: '1538349c433373ed058c291909df5b3e', signed: false });
    });

    it('shows the requestor and the signature of a signed request, without verifying it', async () => {
        const r = await cli(['ocsp', 'inspect-request', '--input', fixture('leaf.ocsp-req-signed.der')]);
        expect(r.stdout).toContain('Requestor:  DirName:CN=example.test');
        expect(r.stdout).toContain('Signed:     yes, ecdsa-with-SHA256 (not verified)');
        expect(r.stdout).toContain('Nonce:      (none)');
        const json = await cli(['ocsp', 'inspect-request', fixture('leaf.ocsp-req-signed.der'), '--json']);
        expect(JSON.parse(json.stdout)).toMatchObject({ version: 1, requests: [{ certId: { serialNumber: { hex: '1001' } } }] });
        const summary = JSON.parse((await cli(['ocsp', 'inspect-request', fixture('leaf.ocsp-req-signed.der'), '--json', '--summary'])).stdout);
        expect(summary).toEqual({ serials: ['1001'], signed: true });
    });

    it('refuses a response given as a request', async () => {
        const r = await cli(['ocsp', 'inspect-request', fixture('leaf.ocsp.der'), '--json']);
        expect(r.code).toBe(1);
        expect(envelope(r.stderr)).toMatchObject({ ok: false, error: { code: 'E_PARSE' } });
    });
});

describe('post-quantum keys (pkinative 1.1.0)', () => {
    it('reports the ML-DSA, SLH-DSA and ML-KEM key kinds', async () => {
        for (const [file, kind] of [['mldsa44.crt.der', 'ml-dsa-44'], ['slhdsa.crt.der', 'slh-dsa-sha2-128s'], ['mlkem768.crt.der', 'ml-kem-768']] as const) {
            const r = await cli(['cert', 'inspect', fixture(file), '--json']);
            expect(r.code, file).toBe(0);
            expect(JSON.parse(r.stdout).subjectPublicKeyInfo.kind, file).toBe(kind);
            expect((await cli(['cert', 'inspect', fixture(file)])).stdout, file).toContain(`Public key: ${kind}`);
        }
    });

    it('reports an unrecognised key algorithm as an info diagnostic, and keeps the key', async () => {
        // The SLH-DSA-SHA2-128s OID (2.16.840.1.101.3.4.3.20) appears three times: tbs signature, SPKI, outer signature.
        // The second one, the SPKI's, moves to an arc no registry names (…3.127).
        const der = fixtureBytes('slhdsa.crt.der').slice();
        const oid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14];
        const at = (from: number): number => der.findIndex((_, i) => i >= from && oid.every((b, j) => der[i + j] === b));
        const spki = at(at(0) + 1);
        der[spki + oid.length - 1] = 0x7f;
        const file = join(emptyDir(), 'unknown-spki.der');
        writeFileSync(file, der);
        const r = await cli(['cert', 'inspect', file, '--json']);
        expect(r.code).toBe(0);
        expect(JSON.parse(r.stdout).subjectPublicKeyInfo.kind).toBe('unknown');
        expect(envelope(r.stderr)).toMatchObject({ diagnostics: [expect.objectContaining({ code: 'PKI_DIAG_SPKI_ALGORITHM_UNRECOGNISED', severity: 'info' })] });
        expect((await cli(['cert', 'inspect', file, '--strict'])).code).toBe(0);
    });

    it('verifies an ML-DSA signature where the host verifies it, and names the host otherwise', async () => {
        const r = await cli(['cert', 'verify-signature', fixture('mldsa44.crt.der'), '--json']);
        if (r.code === 0) {
            expect(JSON.parse(r.stdout)).toEqual({ valid: true, selfSigned: true });
        } else {
            expect(envelope(r.stderr)).toMatchObject({ error: { code: 'E_UNSUPPORTED', pkiCode: 'PKI_CRYPTO_KEY_UNSUPPORTED' } });
        }
    });

    it('names an ML-DSA private key and refuses to sign with it', async () => {
        const inspect = await cli(['key', 'inspect', fixture('mldsa44.key.pem'), '--json']);
        expect(JSON.parse(inspect.stdout)).toMatchObject({ kind: 'ml-dsa-44' });
        const check = await cli(['key', 'check', fixture('mldsa44.key.pem'), '--json']);
        expect(check.code).toBe(1);
        expect(envelope(check.stderr)).toMatchObject({ error: { code: 'E_UNSUPPORTED', pkiCode: 'PKI_CRYPTO_KEY_UNSUPPORTED', message: 'An ML-DSA-44 private key cannot sign: pkinative verifies ML-DSA signatures but does not create them.' } });
        const sign = await cli(['cms', 'sign', '--content', fixture('content.txt'), '--cert', fixture('mldsa44.crt.pem'), '--key', fixture('mldsa44.key.pem'), '-o', join(emptyDir(), 'x.p7s')]);
        expect(sign.code).toBe(1);
        expect(sign.stderr).toContain('cannot sign');
    });

    it('forwards every engine flag as a boolean (pkinative 1.1.0 refuses text)', () => {
        for (const argv of [[], ['--strict'], ['--ber']]) {
            const opts = parseOptions(makeCtx(argv));
            expect(typeof opts.strict, argv.join(' ')).toBe('boolean');
            expect(opts.encodingRules).toMatch(/^(der|ber)$/);
        }
    });
});
