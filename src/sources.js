import fs from 'node:fs';
import { NError } from './error.js';
import { readText } from './util.js';

export class Source {
  constructor(name, url, limit = 0) {
    this.name = name;
    this.url = url;
    this.limit = limit;   // 0 = no limit
  }
}

// Формат строки в sources.txt / SOURCES_LIST:
//   <url>                       → name=url, no limit
//   <name> <url>                → name=name, no limit
//   <name> <limit> <url>        → name=name, limit=N
//   <limit> <url>               → name=url, limit=N
//   <url> <limit>               → name=url, limit=N
// <limit> — целое положительное число. Из источника берётся не более N нод.
export function parseSources(text, origin = 'sources') {
  const out = [];
  text.split('\n').forEach((line, i) => {
    const t = line.trim();
    if (!t || t.startsWith('#')) return;
    const parts = t.split(/\s+/);
    let name = null;
    let limit = 0;
    let url = null;
    for (const part of parts) {
      if (url === null && /^https?:\/\//.test(part)) {
        url = part;
      } else if (name === null && !/^[1-9]\d*$/.test(part)) {
        name = part;
      } else if (limit === 0 && /^[1-9]\d*$/.test(part)) {
        limit = Number(part);
      }
    }
    if (!url) {
      throw NError.config(`${origin}:${i + 1}: URL must be http(s): ${t}`);
    }
    if (!name) name = url;
    out.push(new Source(name, url, limit));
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
