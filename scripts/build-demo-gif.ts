/**
 * pkinative-cli — Demo GIF of the README (`npm run demo:gif`)
 * ============================================================
 *
 * Ported from pkinative's `scripts/build-demo-gif.ts`: the same window, theme,
 * browser driver and GIF89a encoder, so the two READMEs look alike. Fifteen
 * seconds that show what the CLI is for: `npm install pkinative-cli` adds the
 * CLI and its one dependency; `pkinative chain verify` refuses the wrong host
 * with a stable reason code and its RFC, accepts the right one, and gives an
 * agent the same verdict as one line of JSON with its envelope.
 *
 * Nothing on screen is written by hand. The install output is what npm prints
 * in an empty directory, and every command shown is run with the built
 * `dist/cli.cjs`, in a directory holding the TEST-ONLY fixtures of
 * `tests/fixtures/pki/` under the short names the screen shows — so a change
 * of wording in the CLI or the engine shows up the next time this runs, at
 * each release.
 *
 * A terminal drawn in HTML is rendered by a headless Chromium-family browser
 * (`scripts/lib/chromium.ts`, `CHROME_BIN` overrides), driven over the
 * DevTools protocol, and each screenshot is encoded here — a GIF89a writer
 * with LZW and per-frame changed rectangles, no dependency.
 *
 * Writes `docs/assets/demo.gif` and `docs/assets/demo.png` (the last frame,
 * for a reader who prefers no motion).
 *
 * Usage:
 *   npm run build && npx tsx scripts/build-demo-gif.ts [--work <dir>] [--install-output <file>] [--frames <dir>]
 *
 * `--work` is where `npm install pkinative-cli` runs (a temporary directory by
 * default); `--install-output` reads a captured output instead of installing;
 * `--frames` also writes every screenshot there, to review the frames one by one.
 * Exit: 0 written; 1 a command or the install failed, or the GIF is over budget;
 * 2 no Chromium-family browser, or no build.
 */
import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { inflateSync } from 'node:zlib';
import { findChromium } from './lib/chromium.js';

const REPO = join(import.meta.dirname, '..');
const CLI = join(REPO, 'dist', 'cli.cjs');
const FIXTURES = join(REPO, 'tests', 'fixtures', 'pki');
const OUT_GIF = join(REPO, 'docs', 'assets', 'demo.gif');
const OUT_PNG = join(REPO, 'docs', 'assets', 'demo.png');
/** CSS size of the window; the screenshots are taken at twice this. */
const WIDTH = 800;
const HEIGHT = 330;
const SCALE = 2;
export const BUDGET = 1024 * 1024;

// ── What the screen shows ──

/** The short names the screen shows, and the TEST-ONLY fixture each one is. */
const FILES: Readonly<Record<string, string>> = { 'leaf.pem': 'leaf.crt.pem', 'inter.pem': 'inter.crt.pem', 'root.pem': 'root.crt.pem' };
const VERIFY = ['chain', 'verify', 'leaf.pem', '--trust', 'root.pem', '--untrusted', 'inter.pem'];

export interface Run { readonly argv: readonly string[]; readonly code: number; readonly stdout: string[]; readonly stderr: string[] }

/** Run each command with the built CLI, as `pkinative <argv>` runs from the package. */
function runCommands(): Run[] {
    if (!existsSync(CLI)) throw new Error('dist/cli.cjs is missing: run npm run build first');
    const dir = mkdtempSync(join(tmpdir(), 'pkinative-cli-demo-'));
    try {
        for (const [shown, fixture] of Object.entries(FILES)) copyFileSync(join(FIXTURES, fixture), join(dir, shown));
        const argvs = [[...VERIFY, '--host', 'wrong.example.test'], [...VERIFY, '--host', 'example.test'], [...VERIFY, '--host', 'wrong.example.test', '--json', '--summary']];
        const env = { ...process.env, NO_COLOR: '1', FORCE_COLOR: undefined, PKINATIVE_JSON: undefined, PKINATIVE_DEBUG: undefined };
        const runs = argvs.map((argv) => {
            const run = spawnSync(process.execPath, [CLI, ...argv, '--no-config'], { cwd: dir, encoding: 'utf8', env });
            const lines = (text: string): string[] => (text.trimEnd() === '' ? [] : text.trimEnd().split(/\r?\n/));
            return { argv, code: run.status ?? -1, stdout: lines(run.stdout), stderr: lines(run.stderr) };
        });
        const [refused, accepted, agent] = runs as unknown as [Run, Run, Run];
        if (refused.code !== 1 || !refused.stdout.some((l) => l.includes('PKI_REASON_'))) throw new Error(`the wrong host is no longer refused with a reason:\n${refused.stdout.join('\n')}`);
        if (accepted.code !== 0 || accepted.stdout[0] !== 'chain: valid') throw new Error(`the right host is no longer accepted:\n${accepted.stdout.join('\n')}\n${accepted.stderr.join('\n')}`);
        if (agent.code !== 1 || agent.stdout.length !== 1 || !agent.stderr[0]?.startsWith('{"ok":false')) throw new Error(`--json --summary is no longer one report line and one envelope:\n${agent.stdout.join('\n')}`);
        return runs;
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

/** What `npm install pkinative-cli` prints in an empty directory. */
function installOutput(work: string | undefined, captured: string | undefined): string[] {
    if (captured !== undefined) return readFileSync(captured, 'utf8').trimEnd().split(/\r?\n/);
    const dir = mkdtempSync(join(work ?? tmpdir(), 'pkinative-cli-install-'));
    try {
        const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
        const run = spawnSync(npm, ['install', 'pkinative-cli'], { cwd: dir, encoding: 'utf8', shell: process.platform === 'win32' });
        if (run.status !== 0) throw new Error(`npm install pkinative-cli failed:\n${run.stderr}`);
        return run.stdout.trim().split(/\r?\n/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

// ── The page ──

const escape = (text: string): string => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/** One line of JSON, coloured: member names, strings, the codes an agent branches on. */
export function highlightJson(line: string): string {
    const token = /("(?:[^"\\]|\\.)*")(\s*:)?|\b(true|false|null|-?\d+)\b/g;
    let out = '';
    let last = 0;
    for (const m of line.matchAll(token)) {
        out += escape(line.slice(last, m.index));
        const text = escape(m[0]);
        const kind = m[2] !== undefined ? 'kw' : m[1] !== undefined ? (/^"(?:E|PKI)_[A-Z_]+"$/.test(m[1]) ? 'code' : 'st') : 'fn';
        out += `<span class="${kind}">${text}</span>`;
        last = m.index + m[0].length;
    }
    return out + escape(line.slice(last));
}

/** One line of the CLI's text output, coloured as a terminal with colours would show it. */
export function outputLine(line: string): string {
    const verdict = /^(chain: )(valid|INVALID)$/.exec(line);
    if (verdict !== null) return `<span class="dim">${escape(verdict[1] ?? '')}</span><span class="${verdict[2] === 'valid' ? 'ok' : 'ko'}">${escape(verdict[2] ?? '')}</span>`;
    const code = /^(\s*|error )((?:PKI_REASON|E)_[A-Z_]+)(.*)$/.exec(line);
    if (code !== null) return `<span class="ko">${escape(code[1] ?? '')}</span><span class="code">${escape(code[2] ?? '')}</span><span class="dim">${escape(code[3] ?? '')}</span>`;
    return `<span class="dim">${escape(line)}</span>`;
}

interface Screen { readonly tab: 'terminal' | 'agent'; readonly html: string; readonly ms: number }

function screens(install: readonly string[], runs: readonly Run[]): Screen[] {
    const out: Screen[] = [];
    const prompt = '<span class="pr">~/demo $</span> ';
    const cursor = '<span class="cu"></span>';
    const typed = (tab: Screen['tab'], command: string, ms: number): void => {
        for (let n = 2; n < command.length; n += 4) out.push({ tab, html: prompt + escape(command.slice(0, n)) + cursor, ms });
        out.push({ tab, html: prompt + escape(command) + cursor, ms: 450 });
    };
    typed('terminal', 'npm install pkinative-cli', 70);
    const installed = [prompt + 'npm install pkinative-cli', ...install.map((l) => `<span class="dim">${escape(l)}</span>`)];
    out.push({ tab: 'terminal', html: [...installed, prompt + cursor].join('\n'), ms: 2400 });

    for (const [i, run] of runs.entries()) {
        const agent = run.argv.includes('--json');
        const tab = agent ? 'agent' : 'terminal';
        const command = `pkinative ${run.argv.join(' ')}`;
        typed(tab, command, 45);
        const body = agent
            ? [...run.stdout.map(highlightJson), '<span class="ln"># stderr: the envelope</span>', ...run.stderr.map(highlightJson)]
            : [...run.stdout, ...run.stderr].map(outputLine);
        const shown = [prompt + escape(command), ...body, `<span class="ln"># exit ${String(run.code)}</span>`];
        // The agent's screen is the fullest: it ends on the exit status, with no prompt below it to clip.
        out.push({ tab, html: (agent ? shown : [...shown, prompt + cursor]).join('\n'), ms: i === runs.length - 1 ? 5200 : 3800 });
    }
    return out;
}

function page(): string {
    return `<!doctype html><html><head><meta charset="utf-8"><style>
html, body { margin: 0; background: #0b1020; }
.win { box-sizing: border-box; width: ${String(WIDTH)}px; height: ${String(HEIGHT)}px; background: #0f172a; color: #e2e8f0;
  font: 13px/1.55 "Cascadia Mono", Consolas, "SF Mono", Menlo, "DejaVu Sans Mono", monospace; overflow: hidden; }
.bar { display: flex; align-items: center; gap: 8px; height: 36px; padding: 0 14px; background: #1e293b; color: #94a3b8;
  font: 13px system-ui, "Segoe UI", sans-serif; }
.dot { width: 12px; height: 12px; border-radius: 50%; } .r { background: #f87171; } .y { background: #fbbf24; } .g { background: #4ade80; }
.tab { margin-left: 14px; padding: 4px 10px; border-radius: 6px; } .tab.on { background: #0f172a; color: #e2e8f0; }
.brand { margin-left: auto; color: #64748b; }
pre { margin: 0; padding: 18px 20px; white-space: pre-wrap; overflow-wrap: anywhere; font: inherit; }
.pr { color: #38bdf8; } .dim { color: #94a3b8; } .ok { color: #4ade80; font-weight: 700; } .ko { color: #f87171; font-weight: 700; }
.code { color: #fbbf24; font-weight: 700; } .ln { color: #475569; }
.kw { color: #c084fc; } .st { color: #86efac; } .fn { color: #7dd3fc; } .cm { color: #64748b; }
.cu { display: inline-block; width: 8px; height: 17px; vertical-align: -3px; background: #e2e8f0; }
</style></head><body><div class="win"><div class="bar"><span class="dot r"></span><span class="dot y"></span><span class="dot g"></span>
<span class="tab" id="t-terminal">terminal</span><span class="tab" id="t-agent">agent --json</span><span class="brand">pkinative-cli — 1 dependency, offline</span></div>
<pre id="screen"></pre></div>
<script>window.show = (tab, html) => { document.getElementById('screen').innerHTML = html;
for (const t of ['terminal', 'agent']) document.getElementById('t-' + t).className = 'tab' + (t === tab ? ' on' : ''); };</script>
</body></html>`;
}

// ── The browser ──

interface Cdp { send(method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>>; close(): void }

async function openBrowser(browser: string, profile: string): Promise<{ cdp: Cdp; stop: () => Promise<void> }> {
    const child = spawn(browser, ['--headless=new', '--disable-gpu', '--no-sandbox', '--hide-scrollbars', '--no-first-run',
        '--force-color-profile=srgb', '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
    const endpoint = await new Promise<string>((resolve, reject) => {
        let seen = '';
        const timer = setTimeout(() => { reject(new Error('the browser did not open its DevTools endpoint')); }, 20_000);
        child.stderr.on('data', (chunk: Buffer) => {
            seen += chunk.toString();
            const port = /DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//.exec(seen)?.[1];
            if (port !== undefined) { clearTimeout(timer); resolve(`http://127.0.0.1:${port}`); }
        });
        child.on('exit', () => { reject(new Error(`the browser exited before it listened:\n${seen}`)); });
    });
    const targets = await (await fetch(`${endpoint}/json/list`)).json() as Array<{ type: string; webSocketDebuggerUrl: string }>;
    const target = targets.find((t) => t.type === 'page');
    if (target === undefined) throw new Error('the browser opened no page');
    const socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise<void>((resolve, reject) => { socket.onopen = () => { resolve(); }; socket.onerror = () => { reject(new Error('DevTools socket error')); }; });
    let next = 0;
    const pending = new Map<number, { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }>();
    socket.onmessage = (event: { data: unknown }) => {
        const message = JSON.parse(String(event.data)) as { id?: number; result?: Record<string, unknown>; error?: { message: string } };
        const waiter = message.id === undefined ? undefined : pending.get(message.id);
        if (waiter === undefined || message.id === undefined) return;
        pending.delete(message.id);
        if (message.error !== undefined) waiter.reject(new Error(message.error.message));
        else waiter.resolve(message.result ?? {});
    };
    const cdp: Cdp = {
        send: (method, params = {}) => new Promise((resolve, reject) => {
            const id = ++next;
            pending.set(id, { resolve, reject });
            socket.send(JSON.stringify({ id, method, params }));
        }),
        close: () => { socket.close(); },
    };
    // The profile is removed after the browser has exited: before, Windows holds its files open.
    const exited = new Promise<void>((resolve) => { child.once('exit', () => { resolve(); }); });
    return { cdp, stop: async () => { cdp.close(); child.kill(); await exited; } };
}

// ── PNG in, GIF out ──

interface Image { readonly width: number; readonly height: number; readonly rgb: Uint8Array }

function decodePng(png: Buffer): Image {
    let at = 8;
    let width = 0, height = 0, channels = 0;
    const idat: Buffer[] = [];
    while (at < png.length) {
        const length = png.readUInt32BE(at);
        const type = png.toString('latin1', at + 4, at + 8);
        const data = png.subarray(at + 8, at + 8 + length);
        if (type === 'IHDR') {
            width = data.readUInt32BE(0); height = data.readUInt32BE(4);
            const [depth, colour, , , interlace] = [data[8], data[9], data[10], data[11], data[12]];
            if (depth !== 8 || interlace !== 0 || (colour !== 2 && colour !== 6)) throw new Error('unexpected screenshot format');
            channels = colour === 6 ? 4 : 3;
        } else if (type === 'IDAT') idat.push(data);
        at += 12 + length;
    }
    const raw = inflateSync(Buffer.concat(idat));
    const stride = width * channels;
    const pixels = new Uint8Array(height * stride);
    for (let y = 0; y < height; y++) {
        const filter = raw[y * (stride + 1)] ?? 0;
        const line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
        for (let x = 0; x < stride; x++) {
            const a = x >= channels ? pixels[y * stride + x - channels] ?? 0 : 0;
            const b = y > 0 ? pixels[(y - 1) * stride + x] ?? 0 : 0;
            const c = x >= channels && y > 0 ? pixels[(y - 1) * stride + x - channels] ?? 0 : 0;
            const v = line[x] ?? 0;
            let predicted = 0;
            if (filter === 1) predicted = a;
            else if (filter === 2) predicted = b;
            else if (filter === 3) predicted = (a + b) >> 1;
            else if (filter === 4) { const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c); predicted = pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
            pixels[y * stride + x] = (v + predicted) & 0xff;
        }
    }
    const rgb = new Uint8Array(width * height * 3);
    for (let i = 0, j = 0; i < pixels.length; i += channels, j += 3) { rgb[j] = pixels[i] ?? 0; rgb[j + 1] = pixels[i + 1] ?? 0; rgb[j + 2] = pixels[i + 2] ?? 0; }
    return { width, height, rgb };
}

/** The 256 most frequent colours, at 5 bits per channel, then every pixel to its nearest. */
function palette(images: readonly Image[]): { colours: number[]; index: (image: Image) => Uint8Array } {
    const counts = new Map<number, number>();
    for (const image of images) {
        for (let i = 0; i < image.rgb.length; i += 3) {
            const key = ((image.rgb[i] ?? 0) >> 3) << 10 | ((image.rgb[i + 1] ?? 0) >> 3) << 5 | (image.rgb[i + 2] ?? 0) >> 3;
            counts.set(key, (counts.get(key) ?? 0) + 1);
        }
    }
    const colours = [...counts.entries()].sort((x, y) => y[1] - x[1]).slice(0, 256).map(([key]) => key);
    const rgbOf = (key: number): [number, number, number] => [((key >> 10) & 31) * 255 / 31, ((key >> 5) & 31) * 255 / 31, (key & 31) * 255 / 31];
    const nearest = new Map<number, number>();
    const pick = (key: number): number => {
        const known = nearest.get(key);
        if (known !== undefined) return known;
        const [r, g, b] = rgbOf(key);
        let best = 0, bestDistance = Infinity;
        for (const [i, candidate] of colours.entries()) {
            const [cr, cg, cb] = rgbOf(candidate);
            const d = (r - cr) ** 2 * 3 + (g - cg) ** 2 * 4 + (b - cb) ** 2 * 2;
            if (d < bestDistance) { bestDistance = d; best = i; }
        }
        nearest.set(key, best);
        return best;
    };
    const index = (image: Image): Uint8Array => {
        const out = new Uint8Array(image.width * image.height);
        for (let p = 0, i = 0; p < out.length; p++, i += 3) {
            out[p] = pick(((image.rgb[i] ?? 0) >> 3) << 10 | ((image.rgb[i + 1] ?? 0) >> 3) << 5 | (image.rgb[i + 2] ?? 0) >> 3);
        }
        return out;
    };
    return { colours: colours.map((key) => { const [r, g, b] = rgbOf(key); return Math.round(r) << 16 | Math.round(g) << 8 | Math.round(b); }), index };
}

/** GIF LZW (minimum code size 8), packed into sub-blocks. */
function lzw(indices: Uint8Array): Buffer {
    const clear = 256, end = 257;
    const bytes: number[] = [];
    let buffer = 0, bits = 0, size = 9;
    const emit = (code: number): void => {
        buffer |= code << bits; bits += size;
        while (bits >= 8) { bytes.push(buffer & 0xff); buffer >>>= 8; bits -= 8; }
    };
    let table = new Map<number, number>();
    let next = 258;
    emit(clear);
    let prefix = indices[0] ?? 0;
    for (let i = 1; i < indices.length; i++) {
        const k = indices[i] ?? 0;
        const key = prefix << 8 | k;
        const found = table.get(key);
        if (found !== undefined) { prefix = found; continue; }
        emit(prefix);
        if (next < 4096) {
            table.set(key, next++);
            if (next > (1 << size) && size < 12) size++;
        } else {
            emit(clear);
            table = new Map(); next = 258; size = 9;
        }
        prefix = k;
    }
    emit(prefix);
    emit(end);
    if (bits > 0) bytes.push(buffer & 0xff);
    const out: number[] = [8];
    for (let i = 0; i < bytes.length; i += 255) { const block = bytes.slice(i, i + 255); out.push(block.length, ...block); }
    out.push(0);
    return Buffer.from(out);
}

function encodeGif(frames: ReadonlyArray<{ indices: Uint8Array; ms: number }>, width: number, height: number, colours: readonly number[]): Buffer {
    const parts: Buffer[] = [];
    const header = Buffer.alloc(13);
    header.write('GIF89a', 0, 'latin1');
    header.writeUInt16LE(width, 6); header.writeUInt16LE(height, 8);
    header[10] = 0xf7; // global table of 256 colours
    parts.push(header);
    const table = Buffer.alloc(768);
    for (const [i, c] of colours.entries()) { table[i * 3] = c >> 16; table[i * 3 + 1] = (c >> 8) & 0xff; table[i * 3 + 2] = c & 0xff; }
    parts.push(table);
    parts.push(Buffer.from([0x21, 0xff, 0x0b, ...Buffer.from('NETSCAPE2.0', 'latin1'), 0x03, 0x01, 0x00, 0x00, 0x00]));
    let previous: Uint8Array | undefined;
    for (const frame of frames) {
        let x0 = 0, y0 = 0, x1 = width - 1, y1 = height - 1;
        if (previous !== undefined) {
            x0 = width; y0 = height; x1 = -1; y1 = -1;
            for (let y = 0; y < height; y++) {
                for (let x = 0; x < width; x++) {
                    const p = y * width + x;
                    if (frame.indices[p] !== previous[p]) { if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y; }
                }
            }
            if (x1 < 0) { x0 = 0; y0 = 0; x1 = 0; y1 = 0; }
        }
        const w = x1 - x0 + 1, h = y1 - y0 + 1;
        const delay = Math.round(frame.ms / 10);
        parts.push(Buffer.from([0x21, 0xf9, 0x04, 0x04, delay & 0xff, delay >> 8, 0x00, 0x00]));
        const descriptor = Buffer.alloc(10);
        descriptor[0] = 0x2c;
        descriptor.writeUInt16LE(x0, 1); descriptor.writeUInt16LE(y0, 3); descriptor.writeUInt16LE(w, 5); descriptor.writeUInt16LE(h, 7);
        parts.push(descriptor);
        const crop = new Uint8Array(w * h);
        for (let y = 0; y < h; y++) crop.set(frame.indices.subarray((y0 + y) * width + x0, (y0 + y) * width + x0 + w), y * w);
        parts.push(lzw(crop));
        previous = frame.indices;
    }
    parts.push(Buffer.from([0x3b]));
    return Buffer.concat(parts);
}

// ── Main ──

async function main(): Promise<number> {
    const args = process.argv.slice(2);
    const option = (name: string): string | undefined => { const i = args.indexOf(name); return i < 0 ? undefined : args[i + 1]; };
    const browser = findChromium();
    if (browser === null) { console.error('build-demo-gif: no Chromium-family browser found — set CHROME_BIN'); return 2; }

    if (!existsSync(CLI)) { console.error('build-demo-gif: dist/cli.cjs is missing — run npm run build first'); return 2; }
    const runs = runCommands();
    const install = installOutput(option('--work'), option('--install-output'));
    const all = screens(install, runs);

    const work = mkdtempSync(join(tmpdir(), 'pkinative-cli-demo-page-'));
    const html = join(work, 'demo.html');
    writeFileSync(html, page());
    const { cdp, stop } = await openBrowser(browser, join(work, 'profile'));
    const shots: Buffer[] = [];
    try {
        await cdp.send('Emulation.setDeviceMetricsOverride', { width: WIDTH, height: HEIGHT, deviceScaleFactor: SCALE, mobile: false });
        await cdp.send('Page.navigate', { url: pathToFileURL(html).href });
        await cdp.send('Runtime.evaluate', { expression: 'new Promise((r) => { const go = () => document.fonts.ready.then(r); document.readyState === "complete" ? go() : addEventListener("load", go); })', awaitPromise: true });
        for (const screen of all) {
            await cdp.send('Runtime.evaluate', { expression: `show(${JSON.stringify(screen.tab)}, ${JSON.stringify(screen.html)})` });
            const shot = await cdp.send('Page.captureScreenshot', { format: 'png' });
            shots.push(Buffer.from(String(shot['data']), 'base64'));
        }
    } finally {
        await stop();
        rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
    }

    const frames = option('--frames');
    if (frames !== undefined) for (const [i, shot] of shots.entries()) writeFileSync(join(frames, `frame-${String(i).padStart(2, '0')}.png`), shot);
    const images = shots.map(decodePng);
    const first = images[0];
    if (first === undefined) throw new Error('no frame was captured');
    const { colours, index } = palette(images);
    const gif = encodeGif(images.map((image, i) => ({ indices: index(image), ms: all[i]?.ms ?? 100 })), first.width, first.height, colours);
    writeFileSync(OUT_GIF, gif);
    writeFileSync(OUT_PNG, shots[shots.length - 1] ?? Buffer.alloc(0));
    const total = all.reduce((sum, s) => sum + s.ms, 0);
    console.log(`build-demo-gif: ${String(all.length)} frames, ${(total / 1000).toFixed(1)} s, ${String(first.width)}×${String(first.height)}, ` +
        `demo.gif ${(gif.length / 1024).toFixed(0)} KB, demo.png ${((shots[shots.length - 1]?.length ?? 0) / 1024).toFixed(0)} KB`);
    if (gif.length > BUDGET) { console.error(`build-demo-gif: demo.gif is over its ${String(BUDGET / 1024)} KB budget`); return 1; }
    return 0;
}

// Run only as a script: tests/tools/assets.test.ts imports the colouring helpers.
if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename)) {
    main().then((code) => { process.exitCode = code; }, (error: unknown) => {
        console.error(`build-demo-gif: ${error instanceof Error ? error.message : String(error)}`);
        process.exitCode = 1;
    });
}
