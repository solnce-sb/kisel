// Генерация вариантов подписки (по протоколам, IP-resolve, SNI replace).
// Перенос логики фильтрации/сортировки из удалённого server.mjs.

import fs from 'node:fs';
import dns from 'node:dns/promises';
import { renderAll } from './v2keylib.js';

export const PROTOCOLS = ['vless', 'vmess', 'trojan', 'ss', 'tuic', 'hy2'];

// Кэш DNS-резолвов на процесс — чтобы не резолвить одно и то же на каждый chunk.
const _dnsCache = new Map();

/** Читает первое непустое некомментное значение из файла SNI. */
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

/** Фильтр по протоколу. "hy2" матчит и "hy2" и "hysteria2". */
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

/**
 * Резолвит домены в IPv4. Не-IP адреса без A-записи остаются как есть.
 * Возвращает новый массив (оригиналы не мутируются).
 */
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

/**
 * Отфильтровать Reality-ноды.
 * У Reality SNI — часть протокола (pbk/sid/spx), подменять его нельзя,
 * поэтому в -sni варианты такие ноды не попадают.
 */
export function withoutReality(nodes) {
  return nodes.filter(n => n.security !== 'reality');
}

/**
 * Подменяет SNI. Reality-ноды пропускаются (defense: вызывающий код
 * должен был уже отфильтровать их через withoutReality).
 * Ставит allowInsecure=true — как в server.mjs.
 */
export function replaceSni(nodes, sni) {
  if (!sni) return nodes;
  return nodes.map(n => {
    if (n.security === 'reality') return n;
    const c = cloneNode(n);
    c.sni = sni;
    if (c.extra && c.extra.peer) delete c.extra.peer;
    c.allowInsecure = true;
    return c;
  });
}

/**
 * Генерирует ВСЕ варианты кроме "default" (его пишет pipeline отдельно).
 * Возвращает Map<имя_файла, строковое_тело>.
 *
 * Файлы:
 *   default-ip
 *   default-sni, default-ip-sni          — только НЕ-Reality ноды
 *   <proto>, <proto>-ip                  — все ноды протокола
 *   <proto>-sni, <proto>-ip-sni          — только НЕ-Reality ноды протокола
 */
export async function generateVariants(nodes, sni) {
  const files = new Map();
  if (!nodes || nodes.length === 0) return files;

  const ipNodes = await resolveAddresses(nodes);

  // -sni: сначала исключаем Reality, потом подменяем SNI
  let sniNodes = null;
  let ipSniNodes = null;
  if (sni) {
    const nonReality = withoutReality(nodes);
    const nonRealityIp = withoutReality(ipNodes);
    sniNodes = replaceSni(nonReality, sni);
    ipSniNodes = replaceSni(nonRealityIp, sni);
  }

  // Full-подмножество
  files.set('default-ip', renderAll(ipNodes));
  if (sni) {
    files.set('default-sni', renderAll(sniNodes));
    files.set('default-ip-sni', renderAll(ipSniNodes));
  }

  // Per-protocol
  const present = new Set(nodes.map(n => n.protocol === 'hysteria2' ? 'hy2' : n.protocol));
  for (const proto of PROTOCOLS) {
    if (!present.has(proto)) continue;
    const sub = byProtocol(nodes, proto);
    if (!sub.length) continue;
    files.set(proto, renderAll(sub));
    files.set(`${proto}-ip`, renderAll(byProtocol(ipNodes, proto)));
    if (sni) {
      files.set(`${proto}-sni`, renderAll(byProtocol(sniNodes, proto)));
      files.set(`${proto}-ip-sni`, renderAll(byProtocol(ipSniNodes, proto)));
    }
  }

  return files;
}
