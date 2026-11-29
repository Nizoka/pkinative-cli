// The assets rule of verify-docs (scripts/lib/assets.ts): the social preview is
// not stale, the README demo is shown and in budget, and the site and the two
// addresses are the project's. Each condition is perturbed once.
import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { BUDGET, highlightJson, outputLine } from '../../scripts/build-demo-gif.js';
import { checkAssets, pngSize, textSha256, type AssetsInputs, type AssetsManifest } from '../../scripts/lib/assets.js';

const manifest = JSON.parse(readFileSync('docs/data/assets.json', 'utf8')) as AssetsManifest;
const disk = (path: string): Uint8Array | undefined => (existsSync(path) ? new Uint8Array(readFileSync(path)) : undefined);
const repo = (): AssetsInputs => ({
    manifest,
    file: disk,
    readme: readFileSync('README.md', 'utf8'),
    citation: readFileSync('CITATION.cff', 'utf8'),
    security: readFileSync('SECURITY.md', 'utf8'),
    securityTxt: readFileSync('docs/.well-known/security.txt', 'utf8'),
    securityInsights: readFileSync('.github/SECURITY-INSIGHTS.yml', 'utf8'),
});
/** The repository with one file replaced. */
const withFile = (path: string, bytes: Uint8Array | undefined): AssetsInputs => ({ ...repo(), file: (p) => (p === path ? bytes : disk(p)) });

describe('assets rule', () => {
    it('holds for the repository', () => {
        expect(checkAssets(repo())).toEqual([]);
        expect(pngSize(disk(manifest.socialPreview.png) ?? new Uint8Array())).toEqual({ width: 1280, height: 640 });
        expect(manifest.demo.budget).toBe(BUDGET);
    });

    it('catches an SVG edited without re-rasterising, and a PNG of the wrong size or kind', () => {
        const svg = readFileSync(manifest.socialPreview.svg, 'utf8');
        expect(checkAssets(withFile(manifest.socialPreview.svg, Buffer.from(svg.replace('pkinative-cli</text>', 'pkinative-cli 2</text>'))))).toEqual([expect.stringContaining('changed since docs/assets/social-preview.png was rasterised')]);
        // Line endings alone do not make it stale: git stores LF.
        expect(textSha256(Buffer.from(svg.replace(/\n/g, '\r\n')))).toBe(manifest.socialPreview.svgSha256);
        const png = Buffer.from(disk(manifest.socialPreview.png) ?? new Uint8Array());
        const small = Buffer.from(png);
        small.writeUInt32BE(1200, 16);
        expect(checkAssets(withFile(manifest.socialPreview.png, small))).toEqual(['docs/assets/social-preview.png is 1200x640, not 1280x640']);
        expect(checkAssets(withFile(manifest.socialPreview.png, Buffer.from('GIF89a')))).toEqual([expect.stringContaining('missing or not a PNG')]);
        expect(checkAssets(withFile(manifest.socialPreview.svg, undefined))).toEqual(['docs/assets/social-preview.svg is missing']);
    });

    it('catches a demo that is missing, not a GIF89a, over budget or not shown', () => {
        expect(checkAssets(withFile(manifest.demo.gif, undefined))).toEqual([expect.stringContaining('docs/assets/demo.gif is missing or not a GIF89a')]);
        expect(checkAssets(withFile(manifest.demo.gif, Buffer.from('GIF87a....')))).toEqual([expect.stringContaining('not a GIF89a')]);
        expect(checkAssets(withFile(manifest.demo.gif, Buffer.concat([Buffer.from('GIF89a'), Buffer.alloc(manifest.demo.budget)])))).toEqual([expect.stringContaining('over its 1048576-byte budget')]);
        expect(checkAssets(withFile(manifest.demo.png, undefined))).toEqual([expect.stringContaining('docs/assets/demo.png is missing')]);
        const readme = repo().readme;
        expect(checkAssets({ ...repo(), readme: readme.replace(/ alt="[^"]+"/, '') })).toEqual([expect.stringContaining('with a text alternative')]);
    });

    it('catches a sibling site, and a missing hello@ or security@ address', () => {
        const r = repo();
        expect(checkAssets({ ...r, citation: r.citation.replace('https://pkinative.dev', 'https://pdfnative.dev') })).toEqual([
            'CITATION.cff does not give the website https://pkinative.dev',
            'CITATION.cff names pdfnative.dev, a sibling project\'s site',
        ]);
        expect(checkAssets({ ...r, citation: r.citation.replace('hello@pkinative.dev', 'hello@example.test') })).toEqual(['CITATION.cff does not give the address hello@pkinative.dev']);
        expect(checkAssets({ ...r, security: r.security.split('security@pkinative.dev').join('x') })).toEqual(['SECURITY.md does not give the reporting address security@pkinative.dev']);
        expect(checkAssets({ ...r, securityTxt: r.securityTxt.replace('Contact: mailto:security@pkinative.dev\n', '') })).toEqual([
            'docs/.well-known/security.txt does not give the reporting address security@pkinative.dev',
            'docs/.well-known/security.txt has no Contact: mailto:security@pkinative.dev line (RFC 9116 §2.5.3)',
        ]);
        expect(checkAssets({ ...r, securityInsights: r.securityInsights.split('security@pkinative.dev').join('x') })).toEqual(['.github/SECURITY-INSIGHTS.yml does not give the reporting address security@pkinative.dev']);
    });
});

describe('demo colouring', () => {
    it('colours a verdict, a reason code and a JSON member as the engine demo does', () => {
        expect(outputLine('chain: INVALID')).toBe('<span class="dim">chain: </span><span class="ko">INVALID</span>');
        expect(outputLine('chain: valid')).toContain('<span class="ok">valid</span>');
        expect(outputLine('  PKI_REASON_NAME_MISMATCH at x: <y>')).toBe('<span class="ko">  </span><span class="code">PKI_REASON_NAME_MISMATCH</span><span class="dim"> at x: &lt;y&gt;</span>');
        expect(highlightJson('{"ok":false,"code":"E_VERIFY_FAILED","n":2}')).toBe('{<span class="kw">"ok":</span><span class="fn">false</span>,<span class="kw">"code":</span><span class="code">"E_VERIFY_FAILED"</span>,<span class="kw">"n":</span><span class="fn">2</span>}');
    });
});
