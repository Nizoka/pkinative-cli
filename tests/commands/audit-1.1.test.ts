// The findings of the 1.1.0 release audit, each held by a test (ids of the audit
// ledger in the names): the encrypted ML-DSA key, the diagnostics of an
// attribute certificate, the algorithm-mismatch remedy, the PEM request that
// `tsp request` writes, and the sentences of the help an agent acts on.
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ALGORITHM_MISMATCH_REMEDY } from '../../src/utils/output.js';
import { PKI_TO_CLI } from '../../src/utils/pkierr.js';
import { AT, cli, emptyDir, envelope, fixture, fixtureBytes } from '../helpers/io.js';

const PASSWORD = { env: { PKINATIVE_PASSWORD: 'test-only-password' } };
// An encrypted key shows nothing of its algorithm: the refusal says the name comes from the certificate or public key.
const REFUSAL = { code: 'E_UNSUPPORTED', pkiCode: 'PKI_CRYPTO_KEY_UNSUPPORTED', message: 'The certificate or public key of the signing key names ML-DSA-44: such a key cannot sign: pkinative verifies ML-DSA signatures but does not create them.' };

/** A copy of a fixture whose LAST Ed25519 AlgorithmIdentifier (the outer signatureAlgorithm) names Ed448. */
function withOuterAlgorithmChanged(name: string): string {
    const der = fixtureBytes(name).slice();
    const ed25519 = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let last = -1;
    for (let i = 0; i + ed25519.length <= der.length; i++) if (ed25519.every((b, j) => der[i + j] === b)) last = i;
    der[last + ed25519.length - 1] = 0x71;
    const file = join(emptyDir(), name);
    writeFileSync(file, der);
    return file;
}

describe('an encrypted ML-DSA key (A-17)', () => {
    it('is refused by name when the command has its certificate, before any password is asked', async () => {
        const argv = ['cms', 'sign', '--content', fixture('content.txt'), '--cert', fixture('mldsa44.crt.pem'), '--key', fixture('mldsa44.key.enc.pem'), '-o', join(emptyDir(), 'x.p7s'), '--json'];
        for (const options of [PASSWORD, {}]) {
            const r = await cli(argv, options);
            expect(r.code).toBe(1);
            expect(envelope(r.stderr)).toMatchObject({ error: REFUSAL });
        }
    });

    it('is refused by name when its public key is the subject of a self-issued certificate or of a request', async () => {
        const dir = emptyDir();
        const spec = join(dir, 'spec.json');
        writeFileSync(spec, JSON.stringify({ subject: { CN: 'pq.example.test' } }));
        for (const command of ['cert', 'csr']) {
            const r = await cli([command, 'create', '--spec', spec, '--public-key', fixture('mldsa44.crt.pem'), '--key', fixture('mldsa44.key.enc.pem'), '--json'], PASSWORD);
            expect(r.code, command).toBe(1);
            expect(envelope(r.stderr), command).toMatchObject({ error: REFUSAL });
        }
    });

    it('cannot be named without a certificate: the remedy says an ML-DSA key has no type', async () => {
        const r = await cli(['key', 'check', fixture('mldsa44.key.enc.pem'), '--json'], PASSWORD);
        expect(r.code).toBe(2);
        expect(envelope(r.stderr)).toMatchObject({ error: { code: 'E_USAGE', remedy: expect.stringContaining('an ML-DSA key has no type: it cannot sign') } });
        // A forced type fails as the engine says: the password, the data or the type, which AES-CBC cannot tell apart.
        const forced = await cli(['key', 'check', fixture('mldsa44.key.enc.pem'), '--key-type', 'ed25519', '--json'], PASSWORD);
        expect(forced.code).toBe(1);
        expect(envelope(forced.stderr)).toMatchObject({ error: { code: 'E_PASSWORD', message: expect.stringContaining('or the key is not') } });
    });

    it('leaves a classical encrypted key with its certificate alone', async () => {
        const r = await cli(['cms', 'sign', '--content', fixture('content.txt'), '--cert', fixture('leaf.crt.pem'), '--key', fixture('leaf.key.enc.pem'), '--dry-run', '--json'], PASSWORD);
        expect(r.code).toBe(0);
    });

    it('goes by the issuer, whose key signs: an ML-DSA subject is certified, an ML-DSA issuer is refused (V-04)', async () => {
        const spec = join(emptyDir(), 'spec.json');
        writeFileSync(spec, JSON.stringify({ subject: { CN: 'pq.example.test' } }));
        const certified = await cli(['cert', 'create', '--spec', spec, '--issuer', fixture('leaf.crt.pem'), '--public-key', fixture('mldsa44.crt.pem'), '--key', fixture('leaf.key.enc.pem'), '--dry-run', '--json'], PASSWORD);
        expect(certified.code).toBe(0);
        expect(envelope(certified.stderr)).toMatchObject({ ok: true, signatureVerified: true });
        const refused = await cli(['cert', 'create', '--spec', spec, '--issuer', fixture('mldsa44.crt.pem'), '--public-key', fixture('leaf.crt.pem'), '--key', fixture('leaf.key.enc.pem'), '--json'], PASSWORD);
        expect(refused.code).toBe(1);
        expect(envelope(refused.stderr)).toMatchObject({ error: REFUSAL });
    });
});

describe('an ML-DSA path on a host with or without the algorithm (B-13)', () => {
    const PATH = [fixture('mlkem768.crt.der'), '--trust', fixture('mldsa44.crt.pem'), '--at', AT, '--json'];

    it('chain verify answers valid, or the reason PKI_REASON_SIGNATURE_NOT_CHECKED under E_VERIFY_FAILED', async () => {
        const r = await cli(['chain', 'verify', ...PATH]);
        if (r.code === 0) {
            expect(JSON.parse(r.stdout)).toMatchObject({ valid: true });
        } else {
            expect(JSON.parse(r.stdout)).toMatchObject({ valid: false, reasons: [{ code: 'PKI_REASON_SIGNATURE_NOT_CHECKED', errorCode: 'PKI_CRYPTO_KEY_UNSUPPORTED' }] });
            expect(envelope(r.stderr)).toMatchObject({ error: { code: 'E_VERIFY_FAILED' } });
        }
    });

    it('chain validate answers valid, or E_UNSUPPORTED with PKI_CRYPTO_KEY_UNSUPPORTED', async () => {
        const r = await cli(['chain', 'validate', fixture('mlkem768.crt.der'), fixture('mldsa44.crt.pem'), '--trust', fixture('mldsa44.crt.pem'), '--at', AT, '--json']);
        if (r.code === 0) {
            expect(JSON.parse(r.stdout)).toMatchObject({ valid: true });
        } else {
            expect(envelope(r.stderr)).toMatchObject({ error: { code: 'E_UNSUPPORTED', pkiCode: 'PKI_CRYPTO_KEY_UNSUPPORTED' } });
        }
    });
});

describe('the profile of an attribute certificate (B-12)', () => {
    it('reaches the envelope as PKI_DIAG_AC_* diagnostics, and --strict escalates it', async () => {
        const r = await cli(['acert', 'inspect', fixture('acert-profile.der'), '--json']);
        expect(r.code).toBe(0);
        expect(JSON.parse(r.stdout).attributes).toHaveLength(2);
        expect(envelope(r.stderr)).toMatchObject({ ok: true, diagnostics: [{ code: 'PKI_DIAG_AC_ATTRIBUTE_DUPLICATE', severity: 'warning', standard: 'RFC 5755 §4.2.7' }] });
        const strict = await cli(['acert', 'inspect', fixture('acert-profile.der'), '--json', '--strict']);
        expect(strict.code).toBe(1);
        expect(envelope(strict.stderr)).toMatchObject({ error: { code: 'E_CHECK_FAILED', pkiCode: 'PKI_STRICT_DIAGNOSTIC' } });
        // The profile is not the signature: this certificate still verifies.
        const verified = await cli(['acert', 'verify-signature', fixture('acert-profile.der'), '--issuer', fixture('ed25519.crt.pem'), '--json']);
        expect(JSON.parse(verified.stdout)).toEqual({ valid: true });
    });
});

describe('remedies (D-04, D-05)', () => {
    it('names a refused algorithm mismatch and the flag that lifts it, for an AC and for a certificate', async () => {
        const ac = withOuterAlgorithmChanged('acert.der');
        const refused = await cli(['acert', 'verify-signature', ac, '--issuer', fixture('ed25519.crt.pem'), '--json']);
        expect(refused.code).toBe(1);
        expect(envelope(refused.stderr)).toMatchObject({ error: { code: 'E_VERIFY_FAILED', remedy: ALGORITHM_MISMATCH_REMEDY }, diagnostics: [{ code: 'PKI_DIAG_SIGNATURE_ALGORITHM_MISMATCH' }] });
        const lifted = await cli(['acert', 'verify-signature', ac, '--issuer', fixture('ed25519.crt.pem'), '--allow-algorithm-mismatch', '--json']);
        expect(lifted.code).toBe(1);
        expect(envelope(lifted.stderr).error).not.toHaveProperty('remedy');

        const cert = await cli(['cert', 'verify-signature', withOuterAlgorithmChanged('ed25519.crt.der'), '--json']);
        expect(cert.code).toBe(1);
        expect(envelope(cert.stderr)).toMatchObject({ error: { code: 'E_VERIFY_FAILED', remedy: ALGORITHM_MISMATCH_REMEDY } });
        // A plain wrong issuer carries no such remedy.
        const wrong = await cli(['acert', 'verify-signature', fixture('acert.der'), '--issuer', fixture('root.crt.pem'), '--json']);
        expect(envelope(wrong.stderr).error).not.toHaveProperty('remedy');
    });

    it('points a public-key certificate given to acert inspect at cert inspect', async () => {
        const r = await cli(['acert', 'inspect', fixture('leaf.crt.der'), '--json']);
        const remedy = 'if the file is a public-key certificate, read it with: pkinative cert inspect <file>; a PKCS#10 request with: pkinative csr inspect <file>';
        expect(envelope(r.stderr)).toMatchObject({ error: { code: 'E_PARSE', pkiCode: 'PKI_X509_VERSION_INVALID', remedy } });
        // A request fails on the same code: the remedy names both readers and claims neither (V-05).
        expect(envelope((await cli(['acert', 'inspect', fixture('leaf.csr.der'), '--json'])).stderr)).toMatchObject({ error: { remedy } });
    });
});

describe('a PEM time-stamp request (D-08)', () => {
    it('is read back by inspect-request and by verify --request, as tsp request wrote it', async () => {
        const dir = emptyDir();
        const pem = join(dir, 'req.pem');
        const digest = 'cd'.repeat(32);
        expect((await cli(['tsp', 'request', '--digest', digest, '--encoding', 'pem', '--label', 'TIME STAMP REQUEST', '-o', pem])).code).toBe(0);
        const read = await cli(['tsp', 'inspect-request', pem, '--json', '--summary']);
        expect(read.code).toBe(0);
        expect(JSON.parse(read.stdout)).toMatchObject({ hashedMessage: digest, certReq: true });

        const fixturePem = join(dir, 'content.tsq.pem');
        expect((await cli(['pem', 'encode', fixture('content.tsq'), '--label', 'TIME STAMP REQUEST', '-o', fixturePem])).code).toBe(0);
        const verify = await cli(['tsp', 'verify', '--response', fixture('content.tsr'), '--request', fixturePem, '--data', fixture('content.txt'), '--trust', fixture('root.crt.pem'), '--untrusted', fixture('inter.crt.pem'), '--at', AT]);
        expect(verify.stdout).toMatch(/^time-stamp: valid/);

        // Two blocks where one request is expected: refused, and the count reads as a count (V-08).
        const two = join(dir, 'two.pem');
        writeFileSync(two, readFileSync(pem, 'utf8').repeat(2));
        const refused = await cli(['tsp', 'inspect-request', two, '--json']);
        expect(refused.code).toBe(1);
        expect(envelope(refused.stderr)).toMatchObject({ error: { code: 'E_INPUT', message: expect.stringContaining('holds 2 blocks where one time-stamp request is expected') } });
    });
});

describe('the sentences an agent acts on (D-06, D-14, D-16, D-18, D-20, D-25)', () => {
    it('quotes the number of PKI_* mappings from the table, in the help and in schema list', async () => {
        const count = Object.keys(PKI_TO_CLI).length;
        expect(JSON.parse((await cli(['schema', 'errors'])).stdout).pkiToCli).toHaveLength(count);
        expect((await cli(['schema', '--help'])).stdout).toContain(`the ${count} PKI_* to E_* mappings`);
        expect((await cli(['schema', 'list'])).stdout).toContain(`the ${count} PKI_* → E_* mappings`);
    });

    it('says what the debug variable, --summary, --fields and --allow-sha1 really do', async () => {
        const help = (await cli(['--help'])).stdout;
        expect(help).toContain('PKINATIVE_DEBUG=1     the stack of an unexpected E_RUNTIME on stderr');
        expect(help).toContain("--summary         JSON reports: the command's minimal shape");
        expect(help).toMatch(/--fields <a,b\.c> {2}JSON reports \(--json, --format json\): keep only these\n\s+dot-paths/);
        expect(help).toMatch(/--allow-sha1 {6}Accept SHA-1 signatures \(legacy material you trust\), and\n\s+let --hash SHA-1 produce one/);
    });

    it('names the ML-DSA refusal where a signing key is described', async () => {
        for (const command of ['cert', 'csr', 'cms', 'key']) expect((await cli([command, '--help'])).stdout, command).toMatch(/ML-DSA/);
    });

    it('explains the two SHA-1 classes and the inconclusive verdict', async () => {
        const produced = await cli(['cms', 'sign', '--content', fixture('content.txt'), '--cert', fixture('leaf.crt.pem'), '--key', fixture('leaf.key.pem'), '--hash', 'SHA-1', '--dry-run', '--json']);
        expect(envelope(produced.stderr)).toMatchObject({ error: { code: 'E_USAGE', remedy: expect.stringContaining('--allow-sha1') } });
        expect((await cli(['explain', 'E_SECURITY'])).stdout).toContain('Asking to produce SHA-1 without the flag is E_USAGE');
        expect((await cli(['explain', 'E_VERIFY_FAILED'])).stdout).toContain('PKI_REASON_SIGNATURE_NOT_CHECKED means this host cannot verify the algorithm');
    });
});
