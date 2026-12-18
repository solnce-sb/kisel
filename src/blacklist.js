import fs from 'node:fs';
import dns from 'node:dns/promises';
import { IpMatcher } from './v2keylib.js';
import { NError } from './error.js';
import { readText, buffered } from './util.js';

export class Blacklist {
  constructor(entries = []) { this.entries = entries; }
  static empty() { return new Blacklist(); }
  static load(p) {
    if (!fs.existsSync(p)) return Blacklist.empty();
    const text = readText(p);
    return Blacklist.parse(text, p);
  }
  static parse(text, origin = 'blacklist') {
    const entries = [];
    text.split('\n').forEach((line, i) => {
      const t = line.trim();
      if (!t || t.startsWith('#') || t.startsWith('//')) return;
      const value = t.split(/\s+/)[0];
      try { entries.push({ raw: value, matcher: IpMatcher.parse(value) }); }
      catch (e) { throw NError.config(`${origin}:${i + 1}: ${value}: ${e.message}`); }
    });
    return new Blacklist(entries);
  }
  isEmpty() { return this.entries.length === 0; }
  len() { return this.entries.length; }
  hit(ip) { return this.entries.find(e => e.matcher.matches(ip)) || null; }
}

export async function resolveAll(addresses, concurrency = 32) {
  const map = new Map();
  const uniq = [...new Set(addresses)];
  await buffered(uniq, async addr => {
    if (/^\d+\.\d+\.\d+\.\d+$/.test(addr) || addr.includes(':')) {
      map.set(addr, [addr]);
      return;
    }
    try {
      const r = await dns.lookup(addr, { all: true });
      map.set(addr, r.map(x => x.address));
    } catch { map.set(addr, []); }
  }, concurrency);
  return map;
}

export function entryHit(candidate, blacklist, resolvedMap) {
  if (blacklist.isEmpty()) return null;
  const direct = blacklist.hit(candidate.node.address);
  if (direct) return { address: candidate.node.address, entry: direct.raw };
  const ips = resolvedMap.get(candidate.node.address) || [];
  for (const ip of ips) {
    const e = blacklist.hit(ip);
    if (e) return { address: ip, entry: e.raw };
  }
  return null;
}

export function exitHit(exitIp, blacklist) {
  if (!exitIp || blacklist.isEmpty()) return null;
  const e = blacklist.hit(exitIp);
  return e ? { address: exitIp, entry: e.raw } : null;
}
