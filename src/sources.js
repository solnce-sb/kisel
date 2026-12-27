import fs from 'node:fs';
import { NError } from './error.js';
import { readText } from './util.js';

export class Source {
  constructor(name, url) { this.name = name; this.url = url; }
}

// NEW: парсинг из текста (не из файла). Формат тот же, что в sources.txt:
//   <name> <url>
// или просто:
//   <url>
export function parseSources(text, origin = 'sources') {
  const out = [];
  text.split('\n').forEach((line, i) => {
    const t = line.trim();
    if (!t || t.startsWith('#')) return;
    const parts = t.split(/\s+/);
    let name, url;
    if (parts.length >= 2) { [name, url] = parts; }
    else { url = parts[0]; name = url; }
    if (!/^https?:\/\//.test(url)) {
      throw NError.config(`${origin}:${i + 1}: URL must be http(s): ${url}`);
    }
    out.push(new Source(name, url));
  });
  return out;
}

export function loadSources(p) {
  if (!fs.existsSync(p)) return [];
  const text = readText(p);
  return parseSources(text, p);
}

export function loadTelegramChannels(p) {
  if (!fs.existsSync(p)) return [];
  const text = readText(p);
  return text.split('\n')
    .map(l => l.trim())
    .filter(l => l && !l.startsWith('#'))
    .map(l => l.replace(/^https?:\/\/t\.me\//i, '').replace(/^@/, ''));
}

export async function fetchTelegramChannel(channel, opts) {
  const url = `https://t.me/s/${channel}`;
  try {
    const resp = await fetch(url, {
      headers: opts.decorate(),
      signal: AbortSignal.timeout(opts.timeout),
    });
    if (!resp.ok) return { links: [], error: `http ${resp.status}` };
    const html = await resp.text();
    const links = [];
    const re = /(?:vless|vmess|trojan|ss|tuic|hysteria2|hy2):\/\/[^\s"'<>]+/g;
    let m;
    while ((m = re.exec(html)) !== null) links.push(m[0]);
    return { links, error: null };
  } catch (e) {
    return { links: [], error: e.message };
  }
}
