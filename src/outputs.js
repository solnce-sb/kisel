// Генерация вариантов подписки (по протоколам, IP-resolve, SNI replace).
// Перенос логики фильтрации/сортировки из удалённого server.mjs.

import fs from 'node:fs';
import dns from 'node:dns/promises';
import { renderAll } from './v2keylib.js';

export const PROTOCOLS = ['vless', 'vmess', 'trojan', 'ss', 'tuic', 'hy2'];

const _dnsCache = new Map();

export function loadSni(file) {
  if (!file || !fs.existsSync(file)) return null;
  try {
    const text = fs.readFileSync(file, 'utf8');
    for (const line of text.split('\n')) {
      const value = line.split('#')[0].trim();
      if (value) return value;
    }
    return null;
  } catch {
    return null;
  }
}

export function byProtocol(nodes, proto) {
  if (!proto || proto === 'all') return nodes;
  if (proto === 'hy2') return nodes.filter(n => n.protocol === 'hy2' || n.protocol === 'hysteria2');
  return nodes.filter(n => n.protocol === proto);
}

function cloneNode(n) {
  const c = Object.create(Object.getPrototypeOf(n));
  Object.assign(c, n);
  c.extra = { ...(n.extra || {}) };
  c.transport = { ...(n.transport || {}) };
  c.alpn = [...(n.alpn || [])];
  return c;
}

function isIpAddr(addr) {
  return /^\d+\.\d+\.\d+\.\d+$/.test(addr) || String(addr).includes(':');
}

export async function resolveAddresses(nodes, concurrency = 32) {
  const resolveOne = (addr) => {
    if (_dnsCache.has(addr)) return _dnsCache.get(addr);
    const p = (async () => {
      if (isIpAddr(addr)) return addr;
      try {
        const ips = await dns.resolve4(addr);
        return ips.length ? ips[0] : addr;
      } catch {
        return addr;
      }
    })();
    _dnsCache.set(addr, p);
    return p;
  };

  const out = new Array(nodes.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(concurrency, nodes.length) || 1 }, async () => {
    while (true) {
      const i = next++;
      if (i >= nodes.length) return;
      const n = nodes[i];
      const addr = await resolveOne(n.address);
      if (addr === n.address) {
        out[i] = n;
        continue;
      }
      const c = cloneNode(n);
      c.address = addr;
      out[i] = c;
    }
  }));
  return out;
}

export function withTls(nodes) {
  return nodes.filter(n => n.security === 'tls');
}

export function replaceSni(nodes, sni) {
  if (!sni) return nodes;
  return nodes.map(n => {
    if (n.security !== 'tls') return n;
    const c = cloneNode(n);
    c.sni = sni;
    if (c.extra && c.extra.peer) delete c.extra.peer;
    c.allowInsecure = true;
    return c;
  });
}

// NEW: prefix param.
//   null/undefined → 'default-ip', 'vless', 'vless-ip', ... (как раньше)
//   'hard_checked' → 'hard_checked-ip', 'hard_checked-vless', 'hard_checked-vless-ip', ...
export async function generateVariants(nodes, sni, prefix = null) {
  const files = new Map();
  if (!nodes || nodes.length === 0) return files;

  const ipNodes = await resolveAddresses(nodes);

  let sniNodes = null;
  let ipSniNodes = null;
  if (sni) {
    const tlsNodes = withTls(nodes);
    const tlsNodesIp = withTls(ipNodes);
    sniNodes = replaceSni(tlsNodes, sni);
    ipSniNodes = replaceSni(tlsNodesIp, sni);
  }

  const baseName = prefix || 'default';
  files.set(`${baseName}-ip`, renderAll(ipNodes));
  if (sni) {
    files.set(`${baseName}-sni`, renderAll(sniNodes));
    files.set(`${baseName}-ip-sni`, renderAll(ipSniNodes));
  }

  const present = new Set(nodes.map(n => n.protocol === 'hysteria2' ? 'hy2' : n.protocol));
  const protoPrefix = prefix ? `${prefix}-` : '';
  for (const proto of PROTOCOLS) {
    if (!present.has(proto)) continue;
    const sub = byProtocol(nodes, proto);
    if (!sub.length) continue;
    files.set(`${protoPrefix}${proto}`, renderAll(sub));
    files.set(`${protoPrefix}${proto}-ip`, renderAll(byProtocol(ipNodes, proto)));
    if (sni) {
      files.set(`${protoPrefix}${proto}-sni`, renderAll(byProtocol(sniNodes, proto)));
      files.set(`${protoPrefix}${proto}-ip-sni`, renderAll(byProtocol(ipSniNodes, proto)));
    }
  }

  return files;
}
