import Koa, { Context } from 'koa';
import bodyParser from '@koa/bodyparser';
import koaCompress from 'koa-compress';
import TurndownService from 'turndown';
import { Readability } from '@mozilla/readability';
import { request } from 'undici';
import dns from 'node:dns/promises';
import net from 'node:net';
import path from 'node:path';

// Simple in-memory rate limiter: 20 req/min per IP
const RATE_LIMIT = 20;
const RATE_WINDOW_MS = 60 * 1000;
const MAX_BUCKETS = 10_000;
const buckets = new Map<string, { count: number; resetAt: number }>();

const MAX_PDF_BYTES = 20 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const DNS_CACHE_TTL_MS = 30 * 1000;
const MAX_DNS_CACHE = 2_000;
const dnsCache = new Map<string, { allowed: boolean; expiresAt: number }>();

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function rateLimit(ip: string): { ok: boolean; retryAfter?: number } {
  const now = Date.now();
  if (buckets.size >= MAX_BUCKETS) {
    for (const [key, value] of buckets) {
      if (value.resetAt <= now) {
        buckets.delete(key);
      }
    }
    if (buckets.size >= MAX_BUCKETS) {
      buckets.clear();
    }
  }
  const bucket = buckets.get(ip);
  if (!bucket || bucket.resetAt <= now) {
    buckets.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return { ok: true };
  }
  if (bucket.count < RATE_LIMIT) {
    bucket.count += 1;
    return { ok: true };
  }
  return { ok: false, retryAfter: Math.ceil((bucket.resetAt - now) / 1000) };
}

function isPublicIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b, c] = parts;
  if (a === 0) return false; // 0.0.0.0/8
  if (a === 10) return false; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return false; // 100.64.0.0/10 CGNAT
  if (a === 127) return false; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return false; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return false; // 172.16.0.0/12 private / Docker
  if (a === 192 && b === 0 && c === 0) return false; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return false; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return false; // 192.88.99.0/24 6to4 relay
  if (a === 192 && b === 168) return false; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return false; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return false; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return false; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return false; // multicast, reserved, broadcast
  return true;
}

function parseIpv6Groups(ip: string): number[] | null {
  if (ip.includes('%')) return null;
  let normalized = ip.toLowerCase();
  const lastColon = normalized.lastIndexOf(':');
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes('.')) {
    const ipv4Part = normalized.slice(lastColon + 1);
    const octets = ipv4Part.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = normalized.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;
  const rawGroups = [...left, ...Array(missing).fill('0'), ...right];
  if (rawGroups.length !== 8) return null;
  const groups = rawGroups.map((g) => parseInt(g, 16));
  if (groups.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

function isPublicIp(raw: string): boolean {
  const ip = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw;
  const version = net.isIP(ip);
  if (version === 4) {
    return isPublicIpv4(ip);
  }
  if (version === 6) {
    const g = parseIpv6Groups(ip);
    if (!g) return false;
    // Allow only global unicast 2000::/3, excluding special-purpose prefixes.
    if ((g[0] & 0xe000) !== 0x2000) return false;
    if (g[0] === 0x2001 && g[1] === 0x0db8) return false; // 2001:db8::/32 documentation
    if (g[0] === 0x2001 && g[1] === 0x0000) return false; // 2001::/32 Teredo
    if (g[0] === 0x2001 && g[1] === 0x0002 && g[2] === 0x0000) return false; // benchmarking
    if (g[0] === 0x2001 && (g[1] & 0xfff0) === 0x0010) return false; // ORCHID
    if (g[0] === 0x2002) return false; // 2002::/16 6to4
    return true;
  }
  return false;
}

function isBlockedHostname(host: string): boolean {
  return (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  );
}

async function assertSafePublicUrl(target: URL): Promise<void> {
  if (target.protocol !== 'http:' && target.protocol !== 'https:') {
    throw new HttpError(400, 'Only http and https URLs are allowed');
  }
  if (target.username || target.password) {
    throw new HttpError(400, 'Credentials in URL are not allowed');
  }
  const host = target.hostname.toLowerCase().replace(/\.$/, '');
  if (!host || isBlockedHostname(host)) {
    throw new HttpError(403, 'Target host is not allowed');
  }

  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (net.isIP(bare)) {
    if (!isPublicIp(bare)) {
      throw new HttpError(403, 'Target IP address is not allowed');
    }
    return;
  }

  const now = Date.now();
  const cached = dnsCache.get(bare);
  if (cached && cached.expiresAt > now) {
    if (!cached.allowed) {
      throw new HttpError(403, 'Target host resolves to a restricted address');
    }
    return;
  }

  let records: { address: string }[];
  try {
    records = await dns.lookup(bare, { all: true, verbatim: true });
  } catch {
    throw new HttpError(400, 'Failed to resolve target host');
  }

  const allowed = records.length > 0 && records.every((rec) => isPublicIp(rec.address));
  if (dnsCache.size >= MAX_DNS_CACHE) {
    dnsCache.clear();
  }
  dnsCache.set(bare, { allowed, expiresAt: now + DNS_CACHE_TTL_MS });

  if (!allowed) {
    throw new HttpError(403, 'Target host resolves to a restricted address');
  }
}

async function htmlToMarkdown(_url: URL, html: string): Promise<string> {
  // Try Readability first using linkedom
  const { parseHTML } = await import('linkedom');
  let contentHtml = html;
  try {
    let dom = parseHTML(html);
    if (!dom.window.document.documentElement) {
      dom = parseHTML(`<html><body>${html}</body></html>`);
    }
    // Patch minimal API surface like in project jsdom.ts
    Object.defineProperty(dom.window.document.documentElement, 'cloneNode', { value: function () { return this; } });
    const reader = new Readability(dom.window.document as any);
    const parsed = reader.parse();
    if (parsed?.content && parsed.content.length > 0) {
      contentHtml = parsed.content;
    }
  } catch {
    // fall back to whole HTML
  }
  const td = new TurndownService({ codeBlockStyle: 'fenced', preformattedCode: true } as any);
  return td.turndown(contentHtml).trim();
}

async function fetchPageHtml(target: URL): Promise<{ html: string; contentType?: string }> {
  await assertSafePublicUrl(target);
  const { default: puppeteer } = await import('puppeteer');
  const browser = await puppeteer.launch({
    timeout: 15000,
    headless: !Boolean(process.env.DEBUG_BROWSER),
    executablePath: process.env.OVERRIDE_CHROME_EXECUTABLE_PATH,
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-blink-features=AutomationControlled']
  });
  try {
    const page = await browser.newPage();
    await page.setUserAgent((await browser.userAgent()).replace(/Headless/i, ''));
    await page.setRequestInterception(true);
    page.on('request', (req) => {
      void (async () => {
        try {
          const reqUrl = req.url();
          if (reqUrl === 'about:blank') {
            await req.continue();
            return;
          }
          if (reqUrl.startsWith('data:') && !req.isNavigationRequest()) {
            await req.continue();
            return;
          }
          if (!URL.canParse(reqUrl)) {
            await req.abort('blockedbyclient');
            return;
          }
          const parsed = new URL(reqUrl);
          await assertSafePublicUrl(parsed);
          await req.continue();
        } catch {
          await req.abort('blockedbyclient').catch(() => undefined);
        }
      })();
    });
    await page.goto(target.toString(), { waitUntil: 'domcontentloaded', timeout: 15000 });
    const finalUrl = page.url();
    if (URL.canParse(finalUrl)) {
      await assertSafePublicUrl(new URL(finalUrl));
    }
    const html = await page.content();
    return { html, contentType: 'text/html' };
  } finally {
    await browser.close().catch(() => undefined);
  }
}

async function fetchIfPdf(target: URL): Promise<undefined | Uint8Array> {
  let current = target;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    await assertSafePublicUrl(current);
    let r;
    try {
      r = await request(current.toString(), {
        method: 'GET',
        headersTimeout: 10000,
        bodyTimeout: 15000,
      });
    } catch {
      return undefined;
    }

    if (r.statusCode >= 300 && r.statusCode < 400 && r.headers.location) {
      const loc = Array.isArray(r.headers.location) ? r.headers.location[0] : r.headers.location;
      await r.body.dump().catch(() => undefined);
      if (!loc) return undefined;
      try {
        current = new URL(loc, current);
      } catch {
        return undefined;
      }
      continue;
    }

    const ctHeader = r.headers['content-type'];
    const ct = Array.isArray(ctHeader) ? ctHeader[0] : ctHeader;
    if (!ct || !ct.toLowerCase().includes('application/pdf')) {
      await r.body.dump().catch(() => undefined);
      return undefined;
    }

    const lenHeader = r.headers['content-length'];
    const lenStr = Array.isArray(lenHeader) ? lenHeader[0] : lenHeader;
    if (lenStr && Number(lenStr) > MAX_PDF_BYTES) {
      await r.body.dump().catch(() => undefined);
      throw new HttpError(413, 'PDF exceeds maximum allowed size');
    }

    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of r.body) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_PDF_BYTES) {
        r.body.destroy();
        throw new HttpError(413, 'PDF exceeds maximum allowed size');
      }
      chunks.push(buf);
    }
    return new Uint8Array(Buffer.concat(chunks, total));
  }
  return undefined;
}

async function pdfToMarkdown(data: Uint8Array): Promise<string> {
  const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs');
  const pdfjsPkgDir = path.dirname(require.resolve('pdfjs-dist/package.json'));
  const doc = await pdfjs.getDocument({
    data,
    disableFontFace: true,
    verbosity: 0,
    cMapUrl: path.join(pdfjsPkgDir, 'cmaps') + '/'
  }).promise;
  const parts: string[] = [];
  for (let i = 1; i <= doc.numPages; i++) {
    const page = await doc.getPage(i);
    const textContent = await page.getTextContent({ includeMarkedContent: true });
    const lines: string[] = [];
    for (const item of textContent.items as any[]) {
      lines.push((item.str || ''));
      if (item.hasEOL) lines.push('\n');
    }
    const txt = lines.join('');
    parts.push(`\n\n# Page ${i}\n\n${txt}`);
  }
  return parts.join('').trim();
}

function parseUrl(input?: string): URL {
  if (!input) throw new HttpError(400, 'No URL provided');
  const trimmed = input.trim();
  let parsed: URL | undefined;
  if (URL.canParse(trimmed)) {
    parsed = new URL(trimmed);
  } else {
    let decoded = '';
    try {
      decoded = decodeURIComponent(trimmed);
    } catch {
      throw new HttpError(400, 'Invalid URL');
    }
    if (URL.canParse(decoded)) {
      parsed = new URL(decoded);
    }
  }
  if (!parsed) throw new HttpError(400, 'Invalid URL');
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new HttpError(400, 'Only http and https URLs are allowed');
  }
  if (parsed.username || parsed.password) {
    throw new HttpError(400, 'Credentials in URL are not allowed');
  }
  return parsed;
}

async function handleFetchToMarkdown(target: URL): Promise<string> {
  await assertSafePublicUrl(target);
  const maybePdf = await fetchIfPdf(target);
  if (maybePdf) {
    return await pdfToMarkdown(maybePdf);
  }
  const { html } = await fetchPageHtml(target);
  return await htmlToMarkdown(target, html);
}

export async function createServer() {
  const app = new Koa();
  app.proxy = true;
  app.use(async (ctx: Context, next) => {
    try {
      await next();
    } catch (err: any) {
      if (err instanceof HttpError) {
        ctx.status = err.status;
        ctx.type = 'text/plain; charset=utf-8';
        ctx.body = err.message;
        return;
      }
      ctx.status = typeof err?.status === 'number' ? err.status : 502;
      ctx.type = 'text/plain; charset=utf-8';
      ctx.body = ctx.status >= 500 ? 'Failed to fetch target URL' : (err?.message || 'Bad request');
    }
  });
  app.use(koaCompress());
  app.use(bodyParser({ encoding: 'utf-8', jsonLimit: '10mb', formLimit: '10mb' } as any));

  // GET /
  app.use(async (ctx: Context, next) => {
    if (ctx.method === 'GET' && (ctx.path === '/' || ctx.path === '')) {
      ctx.type = 'text/plain; charset=utf-8';
      ctx.body = 'Usage: GET /{URL} or POST / with {"url":"..."}';
      return;
    }
    await next();
  });

  // GET /{URL}
  app.use(async (ctx: Context, next) => {
    if (ctx.method === 'GET' && ctx.path.length > 1) {
      const rl = rateLimit(ctx.ip);
      if (!rl.ok) {
        ctx.status = 429;
        ctx.set('Retry-After', String(rl.retryAfter || 60));
        ctx.body = 'Rate limit exceeded';
        return;
      }
      const raw = ctx.path.slice(1) + (ctx.querystring ? `?${ctx.querystring}` : '');
      const target = parseUrl(raw);
      const md = await handleFetchToMarkdown(target);
      ctx.type = 'text/plain; charset=utf-8';
      ctx.body = md + (md.endsWith('\n') ? '' : '\n');
      return;
    }
    await next();
  });

  // POST /
  app.use(async (ctx: Context, next) => {
    if (ctx.method === 'POST' && ctx.path === '/') {
      const rl = rateLimit(ctx.ip);
      if (!rl.ok) {
        ctx.status = 429;
        ctx.set('Retry-After', String(rl.retryAfter || 60));
        ctx.body = 'Rate limit exceeded';
        return;
      }
      const url = (ctx.request.body as any)?.url || ctx.request.body;
      const target = parseUrl(typeof url === 'string' ? url : '');
      const md = await handleFetchToMarkdown(target);
      ctx.type = 'text/plain; charset=utf-8';
      ctx.body = md + (md.endsWith('\n') ? '' : '\n');
      return;
    }
    await next();
  });

  const port = parseInt(process.env.PORT || '8080', 10);
  app.listen(port, () => {
    // eslint-disable-next-line no-console
    console.log(`Reader listening on :${port}`);
  });

  return app;
}

if (require.main === module) {
  createServer();
}
