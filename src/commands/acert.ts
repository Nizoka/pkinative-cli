// `pkinative acert inspect|verify-signature` — RFC 5755 attribute certificates.
// The engine reads an AC and checks its signature against the issuer the caller
// names; RFC 5755 §5 validation (the holder, the issuer's authority, revocation)
// is not implemented upstream, so there is no `acert verify` (pkinative ADR 0028).

import {
    parseAttributeCertificate,
    verifyAttributeCertificateSignature,
    type AttributeCertificate,
    type AttributeCertificateAttribute,
    type GeneralName,
} from '../core-bridge/index.js';
import { parseOptions, type Ctx } from '../context.js';
import { getStringFlag, hasFlag } from '../utils/args.js';
import { usageError } from '../utils/error.js';
import { emitReport, signatureFailure } from '../utils/output.js';
import { guard, guardAsync } from '../utils/pkierr.js';
import { LABELS, readPkiObject } from '../utils/pki-input.js';
import { dn, generalName, oidName, renderVerdict } from '../utils/render.js';
import { formatInstant } from '../utils/time.js';
import { readCertificate } from './cert.js';

async function readAttributeCertificate(ctx: Ctx): Promise<AttributeCertificate> {
    const obj = await readPkiObject(ctx, getStringFlag(ctx.args.flags, 'input') ?? ctx.args.positionals[0], 'attribute certificate', LABELS.attributeCertificate);
    // A public-key certificate or a request given here fails on its version: the remedy names the commands that read them (audit D-05).
    return guard('Cannot read the attribute certificate', () => parseAttributeCertificate(obj.der, parseOptions(ctx)),
        { PKI_X509_VERSION_INVALID: 'if the file is a public-key certificate, read it with: pkinative cert inspect <file>; a PKCS#10 request with: pkinative csr inspect <file>' });
}

const names = (list: readonly GeneralName[] | undefined): string => (list === undefined || list.length === 0 ? '(none)' : list.map(generalName).join(', '));

function holderLine(ac: AttributeCertificate): string {
    const h = ac.holder;
    if (h.baseCertificateId !== undefined) return `certificate ${h.baseCertificateId.serial.hex} of ${names(h.baseCertificateId.issuer)}`;
    if (h.entityName !== undefined) return names(h.entityName);
    return h.objectDigestInfo === undefined ? '(empty)' : 'object digest';
}

function issuerLine(ac: AttributeCertificate): string {
    const i = ac.issuer;
    if (i.name !== undefined) return dn(i.name);
    return i.issuerName === undefined ? `(${i.form})` : names(i.issuerName);
}

function attributeLine(a: AttributeCertificateAttribute): string {
    const label = oidName(a.oid);
    return a.kind === 'unknown' ? `${label} (${a.values.length} value${a.values.length === 1 ? '' : 's'})` : `${label} [${a.kind}]`;
}

/** The text view of an attribute certificate; the JSON report is the engine's value. */
export function renderAttributeCertificate(ac: AttributeCertificate): string {
    return [
        'Attribute certificate (RFC 5755)',
        `  Serial:      ${ac.serialNumber.hex}`,
        `  Holder:      ${holderLine(ac)}`,
        `  Issuer:      ${issuerLine(ac)}`,
        `  Not before:  ${formatInstant(ac.validity.notBefore.epochMilliseconds)}`,
        `  Not after:   ${formatInstant(ac.validity.notAfter.epochMilliseconds)}`,
        `  Signature:   ${oidName(ac.signatureAlgorithm.oid)}`,
        `  Attributes:  ${ac.attributes.length}`,
        ...ac.attributes.map((a) => `    ${attributeLine(a)}`),
        `  Extensions:  ${ac.extensions.length === 0 ? '(none)' : ac.extensions.map((e) => oidName(e.oid)).join(', ')}`,
    ].join('\n');
}

async function inspect(ctx: Ctx): Promise<void> {
    const ac = await readAttributeCertificate(ctx);
    emitReport(ctx, ac, () => renderAttributeCertificate(ac), () => ({
        serialNumber: ac.serialNumber.hex,
        notBefore: ac.validity.notBefore.epochMilliseconds,
        notAfter: ac.validity.notAfter.epochMilliseconds,
        attributes: ac.attributes.map((a) => a.oid),
    }));
}

async function verifySignature(ctx: Ctx): Promise<void> {
    const ac = await readAttributeCertificate(ctx);
    const issuerPath = getStringFlag(ctx.args.flags, 'issuer');
    if (issuerPath === undefined) throw usageError('acert verify-signature needs --issuer <cert>, the certificate of the AC issuer.');
    const issuer = await readCertificate(ctx, issuerPath, 'issuer certificate');
    const options = { requireAlgorithmMatch: !hasFlag(ctx.args.flags, 'allow-algorithm-mismatch'), allowSha1: ctx.opts.allowSha1 };
    const valid = await guardAsync('Cannot verify the attribute certificate', () => verifyAttributeCertificateSignature(ac, issuer, options));
    emitReport(ctx, { valid }, () => renderVerdict(ctx.color, valid, 'attribute certificate signature', []));
    if (!valid) throw signatureFailure(ctx, 'The attribute certificate signature does not verify against --issuer.');
}

export async function acert(ctx: Ctx): Promise<void> {
    if (ctx.command === 'acert inspect') return inspect(ctx);
    return verifySignature(ctx);
}
