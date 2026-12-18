import { NError } from './error.js';
import { parseBody } from './v2keylib.js';

const DEFAULT_TIMEOUT = 20_000;
const DEFAULT_IDLE = 5_000;

const DEFAULT_USER_AGENT =
  'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36';

export class FetchOptions {
  constructor() {
    this.timeout = DEFAULT_TIMEOUT;
    this.userAgent = DEFAULT_USER_AGENT;
    this.xhwid = '0000000000000000';
    this.acceptInvalidCerts = true;
  }
  decorate(headers = {}) {
    return {
      'User-Agent': this.userAgent,
      'X-Hwid': this.xhwid,
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'ru-RU,ru;q=0.9,en;q=0.8',
      ...headers,
    };
  }
}

export async function fetchText(url, opts = new FetchOptions()) {
  const controller = new AbortController();
  const hardTimer = setTimeout(() => controller.abort(), opts.timeout);
  try {
    const resp = await fetch(url, {
      headers: opts.decorate(),
      signal: controller.signal,
      redirect: 'follow',
    });
    if (!resp.ok) throw NError.fetch(`${url}: http ${resp.status}`);
    return await readIdle(resp, Math.min(Math.floor(opts.timeout / 4), DEFAULT_IDLE));
  } finally {
    clearTimeout(hardTimer);
  }
}

async function readIdle(resp, idleMs) {
  const reader = resp.body?.getReader?.();
  if (!reader) return await resp.text();
  const chunks = [];
  let lastChunkAt = Date.now();
  while (true) {
    if (Date.now() - lastChunkAt > idleMs) break;
    let timer;
    const idleTimer = new Promise(resolve => {
      timer = setTimeout(() => resolve({ timeout: true }), idleMs);
    });
    const result = await Promise.race([reader.read(), idleTimer]);
    clearTimeout(timer);
    if (result.timeout) break;
    if (result.done) break;
    if (result.value) {
      chunks.push(Buffer.from(result.value));
      lastChunkAt = Date.now();
    }
  }
  try { reader.cancel().catch(() => {}); } catch {}
  return Buffer.concat(chunks).toString('utf8');
}

export async function fetchSubscription(url, opts = new FetchOptions()) {
  const text = await fetchText(url, opts);
  const nodes = parseBody(text);
  return { rawLinks: countLinks(text), nodes };
}

function countLinks(text) {
  const m = String(text).match(/\b(vless|vmess|trojan|ss|tuic|hysteria2|hy2):\/\//g);
  if (m) return m.length;
  const decoded = decodeMaybeBase64(text);
  if (decoded) {
    const m2 = decoded.match(/\b(vless|vmess|trojan|ss|tuic|hysteria2|hy2):\/\//g);
    return m2 ? m2.length : 0;
  }
  return 0;
}

function decodeMaybeBase64(text) {
  const cleaned = String(text).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/=]+$/.test(cleaned)) return null;
  try { return Buffer.from(cleaned, 'base64').toString('utf8'); } catch { return null; }
}
