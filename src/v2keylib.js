// Ported from v2keylib (Rust): util.rs, node.rs, links/{vless,vmess,trojan,ss,tuic,hy2}.rs
// и частично subscription.rs/parse_body.

import { NError } from './error.js';

export const Protocol = {
  Vless: 'vless',
  Vmess: 'vmess',
  Trojan: 'trojan',
  Shadowsocks: 'ss',
  Hysteria: 'hysteria',
  Hysteria2: 'hy2',
  Tuic: 'tuic',
  AnyTLS: 'anytls',
  Socks: 'socks',
  Http: 'http',
};

export const Security = { None: 'none', Tls: 'tls', Reality: 'reality' };

export function parseSecurity(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'tls' || s === 'xtls') return Security.Tls;
  if (s === 'reality') return Security.Reality;
  return Security.None;
}

// ---------- base64 / percent ----------

const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function normalizeB64(input) {
  return String(input).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
}

export function b64Decode(input) {
  const clean = normalizeB64(input);
  const trimmed = clean.replace(/=+$/g, '');
  const padded = trimmed + '='.repeat((4 - (trimmed.length % 4)) % 4);
  try { return Buffer.from(padded, 'base64').toString('utf8'); }
  catch { return ''; }
}

export function b64Encode(text) {
  return Buffer.from(String(text), 'utf8').toString('base64');
}

export function percentDecode(s) {
  try { return decodeURIComponent(String(s)); }
  catch { return String(s); }
}

export function percentEncode(s) {
  return encodeURIComponent(String(s)).replace(/[!'()*]/g, c =>
    '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

// ---------- RawLink ----------

export class RawLink {
  constructor() {
    this.scheme = '';
    this.userinfo = null;
    this.host = '';
    this.port = null;
    this.path = null;
    this.query = new Map();
    this.fragment = null;
    this.rawQuery = '';
  }

  q(key) {
    for (const [k, v] of this.query) if (k.toLowerCase() === key.toLowerCase()) return v;
    return null;
  }
  qci(key) { return this.q(key); }
  has(key) { return this.q(key) != null; }
  portOr(def) { return this.port == null ? def : this.port; }
  label() { return this.fragment || null; }

  static parse(input) {
    const raw = new RawLink();
    let text = String(input || '').trim();
    const schemeEnd = text.indexOf('://');
    if (schemeEnd <= 0) throw NError.parse(`missing scheme: ${text.slice(0, 48)}`);
    raw.scheme = text.slice(0, schemeEnd).toLowerCase();
    text = text.slice(schemeEnd + 3);

    let authEnd = text.length;
    for (const ch of ['/', '?', '#']) {
      const i = text.indexOf(ch);
      if (i >= 0 && i < authEnd) authEnd = i;
    }
    let authority = text.slice(0, authEnd);
    let rest = text.slice(authEnd);

    const at = authority.lastIndexOf('@');
    let hostport;
    if (at >= 0) {
      raw.userinfo = percentDecode(authority.slice(0, at));
      hostport = authority.slice(at + 1);
    } else {
      hostport = authority;
    }

    hostport = hostport.replace(/\/+$/, '');
    if (hostport.startsWith('[')) {
      const close = hostport.indexOf(']');
      if (close < 0) throw NError.parse('unterminated ipv6 literal');
      raw.host = hostport.slice(1, close);
      const tail = hostport.slice(close + 1);
      if (tail.startsWith(':') && tail.length > 1) {
        const p = Number(tail.slice(1));
        if (!Number.isInteger(p) || p <= 0 || p > 65535) throw NError.parse(`bad port: ${tail}`);
        raw.port = p;
      }
    } else {
      const colon = hostport.lastIndexOf(':');
      if (colon > 0) {
        const pstr = hostport.slice(colon + 1);
        if (pstr && /^\d+$/.test(pstr)) {
          const p = Number(pstr);
          if (p > 0 && p <= 65535) { raw.host = hostport.slice(0, colon); raw.port = p; }
          else { raw.host = hostport; }
        } else { raw.host = hostport; }
      } else { raw.host = hostport; }
    }
    if (!raw.host) throw NError.parse('empty host');

    const pathQ = rest.indexOf('?');
    const pathH = rest.indexOf('#');
    let pathEnd = rest.length;
    if (pathQ >= 0 && pathQ < pathEnd) pathEnd = pathQ;
    if (pathH >= 0 && pathH < pathEnd) pathEnd = pathH;
    const rawPath = rest.slice(0, pathEnd);
    if (rawPath) raw.path = percentDecode(rawPath);
    rest = rest.slice(pathEnd);

    if (rest.startsWith('?')) {
      rest = rest.slice(1);
      const hash = rest.indexOf('#');
      let qs;
      if (hash >= 0) { qs = rest.slice(0, hash); raw.fragment = percentDecode(rest.slice(hash + 1)); }
      else qs = rest;
      raw.rawQuery = qs;
      for (const pair of qs.split('&')) {
        if (!pair) continue;
        const eq = pair.indexOf('=');
        const k = eq < 0 ? pair : pair.slice(0, eq);
        const v = eq < 0 ? '' : pair.slice(eq + 1);
        raw.query.set(percentDecode(k), percentDecode(v));
      }
    } else if (rest.startsWith('#')) {
      raw.fragment = percentDecode(rest.slice(1));
    }
    return raw;
  }

  buildQuery(items) {
    if (!items.length) return '';
    const parts = items.map(([k, v]) => `${k}=${percentEncode(v)}`);
    return '?' + parts.join('&');
  }
}

// ---------- TransportKind ----------

const TRANSPORT_KINDS = new Set([
  'tcp', 'ws', 'http', 'h2', 'grpc', 'quic', 'kcp', 'httpupgrade', 'xhttp', 'splithttp',
]);

// NEW: алиасы для нестандартных форматов (Xray JSON из подписок
// использует `method: raw/websocket` вместо `network`).
const TRANSPORT_ALIASES = {
  'websocket': 'ws',
  'raw': 'tcp',
  'splithttp': 'xhttp',
};

export function parseTransportKind(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return 'tcp';
  if (TRANSPORT_ALIASES[s]) return TRANSPORT_ALIASES[s];
  return TRANSPORT_KINDS.has(s) ? s : 'tcp';
}

// ---------- Node ----------

export class Node {
  constructor(protocol, address, port) {
    this.protocol = protocol;
    this.address = address;
    this.port = port;
    this.uuid = null;
    this.password = null;
    this.method = null;
    this.label = null;
    this.security = Security.None;
    this.sni = null;
    this.alpn = [];
    this.fingerprint = null;
    this.publicKey = null;
    this.shortId = null;
    this.spiderX = null;
    this.allowInsecure = false;
    this.flow = null;
    this.portHopping = null;
    this.upMbps = null;
    this.downMbps = null;
    this.obfs = null;
    this.extra = {};
    this.transport = {
      kind: 'tcp',
      path: null,
      host: null,
      serviceName: null,
      mode: null,
      headerType: null,
      seed: null,
    };
  }

  withUuid(u) { this.uuid = u; return this; }

  effectiveSni() {
    if (this.sni && this.sni.length) return this.sni;
    if (this.transport.host) {
      const first = String(this.transport.host).split(',')[0].trim();
      return first || null;
    }
    return null;
  }

  strictKey() {
    return [
      this.protocol,
      `${this.address}:${this.port}`,
      this.uuid || '',
      this.password || '',
      this.method || '',
      this.security,
      this.sni || '',
      this.transport.kind,
      this.transport.path || '',
      this.transport.host || '',
      this.transport.serviceName || '',
      this.transport.headerType || '',
      this.flow || '',
      this.publicKey || '',
      this.shortId || '',
      this.obfs || '',
    ].join('|');
  }

  displayName(index) {
    if (this.label) return this.label;
    return `${this.protocol}-${index}`;
  }

  socketAddr() { return `${this.address}:${this.port}`; }

  static uniqueNames(nodes) {
    const out = [];
    const seen = new Set();
    nodes.forEach((n, i) => {
      let base = n.label && n.label.length ? n.label : `${n.protocol}-${i}`;
      let name = base;
      let k = 1;
      while (seen.has(name)) { name = `${base}-${k++}`; }
      seen.add(name);
      out.push(name);
    });
    return out;
  }
}

// ---------- transport helpers ----------

const KNOWN_QUERY_KEYS = new Set([
  'type','security','encryption','sni','peer','host','path','alpn','fp','pbk','sid','spx',
  'flow','mode','servicename','headertype','seed','allowinsecure','insecure','skip-cert-verify',
  'obfs','obfs-password','obfsparam','mport','port-hopping','up','down','upmbps','downmbps',
  'congestion_control','level','remarks','name','label',
]);

function knownQueryKey(k) {
  return KNOWN_QUERY_KEYS.has(String(k).toLowerCase());
}

function transportFromQuery(raw) {
  const declared = raw.qci('type');
  const kind = parseTransportKind(declared || 'tcp');
  const t = {
    kind,
    path: raw.qci('path'),
    host: raw.qci('host'),
    serviceName: raw.qci('serviceName') || raw.qci('servicename'),
    mode: raw.qci('mode'),
    headerType: raw.qci('headerType') || raw.qci('headertype'),
    seed: raw.qci('seed'),
  };
  return t;
}

function collectExtra(raw) {
  const out = {};
  for (const [k, v] of raw.query) {
    if (!knownQueryKey(k)) out[k] = v;
  }
  return out;
}

const INTERNAL_MARKERS = new Set(['country','city','anycast','ip','cascade','ping','mbps','exit','checks','unblocks','ruworks','social','source']);

function buildQueryWithTransport(items, t) {
  const out = items.slice();
  if (t.kind && t.kind !== 'tcp') out.push(['type', t.kind]);
  for (const [key, value] of [
    ['path', t.path], ['host', t.host], ['serviceName', t.serviceName],
    ['mode', t.mode], ['headerType', t.headerType], ['seed', t.seed],
  ]) {
    if (value != null && String(value).length) out.push([key, String(value)]);
  }
  return out;
}

function splitList(raw) {
  return String(raw || '').split(',').map(s => s.trim()).filter(s => s.length > 0);
}

function parseBool(raw) {
  return ['1','true','yes','on'].includes(String(raw || '').toLowerCase().trim());
}

function hostPart(address) {
  if (address.includes(':') && !address.startsWith('[')) return `[${address}]`;
  return address;
}

// ---------- vless ----------

export function parseVless(link) {
  const raw = RawLink.parse(link);
  const uuid = raw.userinfo;
  if (!uuid) throw NError.parse('vless: missing uuid');
  const node = new Node(Protocol.Vless, raw.host, raw.portOr(443)).withUuid(uuid);
  node.transport = transportFromQuery(raw);

  const sec = raw.qci('security');
  if (sec) node.security = parseSecurity(sec);

  const enc = raw.qci('encryption');
  if (enc && enc.toLowerCase() !== 'none') node.extra.encryption = enc;

  node.flow = raw.qci('flow');
  node.sni = raw.qci('sni') || raw.qci('peer');
  node.fingerprint = raw.qci('fp');
  node.publicKey = raw.qci('pbk');
  node.shortId = raw.qci('sid');
  node.spiderX = raw.qci('spx');

  const alpn = raw.qci('alpn');
  if (alpn) node.alpn = splitList(alpn);

  const ins = raw.qci('allowInsecure') || raw.qci('insecure') || raw.qci('skip-cert-verify');
  if (ins != null) node.allowInsecure = parseBool(ins);

  node.label = raw.qci('label') || raw.label();
  Object.assign(node.extra, collectExtra(raw));
  return node;
}

function renderVless(node) {
  if (!node.uuid) throw NError.render('vless: missing uuid');
  const items = [];
  if (node.security !== Security.None) items.push(['security', node.security]);
  items.push(['encryption', node.extra.encryption || 'none']);
  if (node.flow) items.push(['flow', node.flow]);
  if (node.sni) items.push(['sni', node.sni]);
  if (node.fingerprint) items.push(['fp', node.fingerprint]);
  if (node.publicKey) items.push(['pbk', node.publicKey]);
  if (node.shortId) items.push(['sid', node.shortId]);
  if (node.spiderX) items.push(['spx', node.spiderX]);
  if (node.alpn.length) items.push(['alpn', node.alpn.join(',')]);
  if (node.allowInsecure) items.push(['allowInsecure', '1']);
  for (const [k, v] of Object.entries(node.extra)) {
    if (k === 'encryption') continue;
    if (!v) continue;
    if (INTERNAL_MARKERS.has(k)) continue;
    items.push([k, String(v)]);
  }
  const query = buildQueryWithTransport(items, node.transport);
  const qs = query.length ? '?' + query.map(([k, v]) => `${k}=${percentEncode(v)}`).join('&') : '';
  const frag = node.label ? `#${percentEncode(node.label)}` : '';
  return `vless://${node.uuid}@${hostPart(node.address)}:${node.port}${qs}${frag}`;
}

// ---------- vmess ----------

function normalizeUuid(id) {
  const trimmed = String(id || '').trim().replace(/^0x/, '');
  const m = trimmed.match(/^([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})$/i);
  if (!m) return null;
  return `${m[1]}-${m[2]}-${m[3]}-${m[4]}-${m[5]}`.toLowerCase();
}

export function parseVmess(link) {
  const payload = String(link).trim().split('://')[1] || '';
  const decoded = b64Decode(percentDecode(payload.trim()));
  if (!decoded) throw NError.parse('vmess: empty payload');
  let json;
  try { json = JSON.parse(decoded); }
  catch (e) { throw NError.parse(`vmess json: ${e.message}`); }

  const add = json.add; const port = Number(json.port); const id = json.id;
  if (!add || !port || !id) throw NError.parse('vmess: missing add/port/id');
  const uuid = normalizeUuid(id);
  if (!uuid) throw NError.parse(`vmess: bad uuid ${id}`);
  const aid = Number(json.aid || 0);
  if (aid !== 0) throw NError.unsupported(`vmess alterId=${aid} is not supported`);

  const net = json.net || 'tcp';
  const node = new Node(Protocol.Vmess, add, port).withUuid(uuid);
  node.transport = {
    kind: parseTransportKind(net),
    path: json.path || null,
    host: json.host || null,
    serviceName: json.serviceName || null,
    mode: json.mode || null,
    headerType: json.type && json.type !== 'none' ? json.type : (net === 'tcp' ? json.type || null : null),
    seed: null,
  };
  const tls = String(json.tls || '').toLowerCase();
  if (tls === 'tls' || tls === 'xtls') node.security = Security.Tls;
  else if (tls === 'reality') node.security = Security.Reality;
  else node.security = Security.None;

  node.sni = json.sni || (net !== 'tcp' ? json.host : null) || null;
  node.alpn = json.alpn ? splitList(json.alpn) : [];
  node.fingerprint = json.fp || null;
  node.publicKey = json.pbk || null;
  node.shortId = json.sid || null;
  node.spiderX = json.spx || null;
  node.allowInsecure = json.allowInsecure ? parseBool(json.allowInsecure) : false;
  node.label = json.ps || json.remarks || null;
  if (json.scy && json.scy !== 'auto') node.extra.scy = json.scy;
  return node;
}

function renderVmess(node) {
  if (!node.uuid) throw NError.render('vmess: missing uuid');
  const t = node.transport;
  const json = {
    v: '2',
    ps: node.label || '',
    add: node.address,
    port: String(node.port),
    id: node.uuid,
    aid: '0',
    scy: node.extra.scy || 'auto',
    net: t.kind,
    type: (t.kind === 'tcp' ? (t.headerType || 'none') : (t.headerType || '')),
    host: t.host || '',
    path: t.path || '',
    tls: node.security === Security.Tls ? 'tls' : (node.security === Security.Reality ? 'reality' : ''),
    sni: node.sni || '',
    alpn: node.alpn.length ? node.alpn.join(',') : '',
    fp: node.fingerprint || '',
    serviceName: t.serviceName || '',
    mode: t.mode || '',
    pbk: node.publicKey || '',
    sid: node.shortId || '',
    spx: node.spiderX || '',
    allowInsecure: node.allowInsecure ? '1' : '',
  };
  for (const k of Object.keys(json)) {
    if (json[k] === '' || json[k] == null) delete json[k];
  }
  return `vmess://${b64Encode(JSON.stringify(json))}`;
}

// ---------- trojan ----------

export function parseTrojan(link) {
  const raw = RawLink.parse(link);
  if (!raw.userinfo) throw NError.parse('trojan: missing password');
  const node = new Node(Protocol.Trojan, raw.host, raw.portOr(443));
  node.password = raw.userinfo;
  node.security = Security.Tls;
  node.transport = transportFromQuery(raw);
  node.sni = raw.qci('sni') || raw.qci('peer') || raw.qci('host');
  node.fingerprint = raw.qci('fp');
  node.flow = raw.qci('flow');
  const alpn = raw.qci('alpn');
  if (alpn) node.alpn = splitList(alpn);
  const ins = raw.qci('allowInsecure') || raw.qci('insecure') || raw.qci('skip-cert-verify');
  if (ins != null) node.allowInsecure = parseBool(ins);
  node.publicKey = raw.qci('pbk');
  node.shortId = raw.qci('sid');
  if (raw.qci('security') === 'reality') node.security = Security.Reality;
  node.label = raw.label();
  Object.assign(node.extra, collectExtra(raw));
  return node;
}

function renderTrojan(node) {
  if (!node.password) throw NError.render('trojan: missing password');
  const items = [];
  if (node.sni) items.push(['sni', node.sni]);
  if (node.fingerprint) items.push(['fp', node.fingerprint]);
  if (node.alpn.length) items.push(['alpn', node.alpn.join(',')]);
  if (node.allowInsecure) items.push(['allowInsecure', '1']);
  if (node.publicKey) items.push(['pbk', node.publicKey]);
  if (node.shortId) items.push(['sid', node.shortId]);
  if (node.security === Security.Reality) items.push(['security', 'reality']);
  for (const [k, v] of Object.entries(node.extra)) {
    if (!v || INTERNAL_MARKERS.has(k)) continue;
    items.push([k, String(v)]);
  }
  const query = buildQueryWithTransport(items, node.transport);
  const qs = query.length ? '?' + query.map(([k, v]) => `${k}=${percentEncode(v)}`).join('&') : '';
  const frag = node.label ? `#${percentEncode(node.label)}` : '';
  return `trojan://${percentEncode(node.password)}@${hostPart(node.address)}:${node.port}${qs}${frag}`;
}

// ---------- shadowsocks ----------

export function parseShadowsocks(link) {
  let text = String(link).trim();
  if (!text.startsWith('ss://')) throw NError.parse('ss: bad scheme');
  let body = text.slice(5);
  let frag = '';
  const hash = body.indexOf('#');
  if (hash >= 0) { frag = percentDecode(body.slice(hash + 1)); body = body.slice(0, hash); }
  let query = '';
  const qidx = body.indexOf('?');
  if (qidx >= 0) { query = body.slice(qidx + 1); body = body.slice(0, qidx); }

  let method, password, host, port;

  if (body.includes('@')) {
    const at = body.lastIndexOf('@');
    const userB64 = body.slice(0, at);
    const hostPort = body.slice(at + 1);
    const decoded = b64Decode(userB64);
    const colon = decoded.indexOf(':');
    if (colon < 0) throw NError.parse('ss: bad credentials');
    method = decoded.slice(0, colon);
    password = decoded.slice(colon + 1);
    const hp = hostPort.match(/^\[?([^\]]+)\]?:(\d+)$/);
    if (!hp) throw NError.parse('ss: bad host:port');
    host = hp[1];
    port = Number(hp[2]);
  } else {
    const decoded = b64Decode(body);
    const at = decoded.lastIndexOf('@');
    if (at < 0) throw NError.parse('ss: bad payload');
    const cred = decoded.slice(0, at);
    const hostPort = decoded.slice(at + 1);
    const colon = cred.indexOf(':');
    if (colon < 0) throw NError.parse('ss: bad credentials');
    method = cred.slice(0, colon);
    password = cred.slice(colon + 1);
    const hp = hostPort.match(/^\[?([^\]]+)\]?:(\d+)$/);
    if (!hp) throw NError.parse('ss: bad host:port');
    host = hp[1];
    port = Number(hp[2]);
  }

  const node = new Node(Protocol.Shadowsocks, host, port);
  node.method = method;
  node.password = password;
  node.label = frag || null;

  if (query) {
    for (const pair of query.split('&')) {
      const eq = pair.indexOf('=');
      const k = eq < 0 ? pair : pair.slice(0, eq);
      const v = eq < 0 ? '' : percentDecode(pair.slice(eq + 1));
      if (k === 'plugin') {
        const parts = v.split(';');
        const plugin = parts[0];
        if (plugin.startsWith('obfs')) {
          for (const seg of parts.slice(1)) {
            const [pk, pv] = seg.split('=');
            if (pk === 'obfs') node.obfs = pv;
            else if (pk === 'obfs-host') node.transport.host = pv;
            else if (pk === 'obfs-uri') node.transport.path = pv;
          }
        }
      }
    }
  }
  return node;
}

function renderShadowsocks(node) {
  if (!node.method || !node.password) throw NError.render('ss: missing method/password');
  const userB64 = b64Encode(`${node.method}:${node.password}`);
  let query = '';
  if (node.obfs) {
    const parts = ['obfs-local', `obfs=${node.obfs}`];
    if (node.transport.host) parts.push(`obfs-host=${node.transport.host}`);
    if (node.transport.path) parts.push(`obfs-uri=${node.transport.path}`);
    query = '?plugin=' + percentEncode(parts.join(';'));
  }
  const frag = node.label ? `#${percentEncode(node.label)}` : '';
  return `ss://${userB64}@${hostPart(node.address)}:${node.port}${query}${frag}`;
}

// ---------- tuic ----------

export function parseTuic(link) {
  const raw = RawLink.parse(link);
  let uuid = null, password = null;
  if (raw.userinfo) {
    const sep = raw.userinfo.indexOf(':');
    if (sep < 0) uuid = raw.userinfo;
    else { uuid = raw.userinfo.slice(0, sep); password = raw.userinfo.slice(sep + 1); }
  }
  const node = new Node(Protocol.Tuic, raw.host, raw.portOr(443));
  node.uuid = uuid;
  node.password = password;
  node.security = Security.Tls;
  const cc = raw.qci('congestion_control') || raw.qci('congestion');
  if (cc) node.obfs = cc;
  node.sni = raw.qci('sni') || raw.qci('peer');
  const alpn = raw.qci('alpn');
  if (alpn) node.alpn = splitList(alpn);
  const ins = raw.qci('allow_insecure') || raw.qci('insecure');
  if (ins != null) node.allowInsecure = parseBool(ins);
  node.label = raw.label();
  return node;
}

function renderTuic(node) {
  if (!node.uuid) throw NError.render('tuic: missing uuid');
  const items = [];
  if (node.sni) items.push(['sni', node.sni]);
  if (node.obfs) items.push(['congestion_control', node.obfs]);
  if (node.alpn.length) items.push(['alpn', node.alpn.join(',')]);
  if (node.allowInsecure) items.push(['allow_insecure', '1']);
  const creds = node.password ? `${node.uuid}:${percentEncode(node.password)}` : node.uuid;
  const query = items.length ? '?' + items.map(([k, v]) => `${k}=${percentEncode(v)}`).join('&') : '';
  const frag = node.label ? `#${percentEncode(node.label)}` : '';
  return `tuic://${creds}@${hostPart(node.address)}:${node.port}${query}${frag}`;
}

// ---------- hysteria2 ----------

export function parseHysteria2(link) {
  const raw = RawLink.parse(link);
  if (!raw.userinfo) throw NError.parse('hy2: missing auth');
  const node = new Node(Protocol.Hysteria2, raw.host, raw.portOr(443));
  node.password = raw.userinfo;
  node.security = Security.Tls;
  node.sni = raw.qci('sni') || raw.qci('peer');
  const alpn = raw.qci('alpn');
  if (alpn) node.alpn = splitList(alpn);
  const ins = raw.qci('insecure') || raw.qci('allow_insecure');
  if (ins != null) node.allowInsecure = parseBool(ins);
  node.obfs = raw.qci('obfs') || null;
  if (node.obfs) {
    const opw = raw.qci('obfs-password') || raw.qci('obfsParam');
    if (opw) node.extra['obfs-password'] = opw;
  }
  const hop = raw.qci('mport') || raw.qci('port-hopping');
  if (hop) node.portHopping = hop;
  node.label = raw.label();
  return node;
}

function renderHysteria2(node) {
  if (!node.password) throw NError.render('hy2: missing password');
  const items = [];
  if (node.sni) items.push(['sni', node.sni]);
  if (node.obfs) items.push(['obfs', node.obfs]);
  if (node.obfs && node.extra['obfs-password']) items.push(['obfs-password', node.extra['obfs-password']]);
  if (node.alpn.length) items.push(['alpn', node.alpn.join(',')]);
  if (node.allowInsecure) items.push(['insecure', '1']);
  if (node.portHopping) items.push(['mport', node.portHopping]);
  const query = items.length ? '?' + items.map(([k, v]) => `${k}=${percentEncode(v)}`).join('&') : '';
  const frag = node.label ? `#${percentEncode(node.label)}` : '';
  return `hysteria2://${percentEncode(node.password)}@${hostPart(node.address)}:${node.port}${query}${frag}`;
}

// ---------- dispatcher ----------

export function parseLink(link) {
  const trimmed = String(link).trim();
  if (!trimmed) throw NError.parse('empty link');
  const scheme = trimmed.split('://')[0].toLowerCase();
  switch (scheme) {
    case 'vless': return parseVless(trimmed);
    case 'vmess': return parseVmess(trimmed);
    case 'trojan': return parseTrojan(trimmed);
    case 'ss': return parseShadowsocks(trimmed);
    case 'tuic': return parseTuic(trimmed);
    case 'hysteria2':
    case 'hy2': return parseHysteria2(trimmed);
    default: throw NError.unsupported(`scheme ${scheme} not supported`);
  }
}

export function renderLink(node) {
  switch (node.protocol) {
    case Protocol.Vless: return renderVless(node);
    case Protocol.Vmess: return renderVmess(node);
    case Protocol.Trojan: return renderTrojan(node);
    case Protocol.Shadowsocks: return renderShadowsocks(node);
    case Protocol.Tuic: return renderTuic(node);
    case Protocol.Hysteria2: return renderHysteria2(node);
    default: throw NError.unsupported(`render ${node.protocol}`);
  }
}

export function renderAll(nodes) {
  return nodes.map(renderLink).join('\n');
}

// ---------- Xray JSON outbound parser ----------
// NEW: парсит один outbound из Xray-конфига (JSON-подписки).
// Поддерживает два варианта:
//   1. Стандартный Xray: settings.vnext[] / settings.servers[]
//   2. Flattened variant (JSON-подписки типа MIFA): address/port/id прямо под settings,
//      transport через `method` вместо `network`, Reality `password` вместо `publicKey`.
function parseXrayOutbound(ob, remarks = null) {
  if (!ob || typeof ob !== 'object') return null;
  const protocol = String(ob.protocol || '').toLowerCase();
  if (!protocol) return null;

  const settings = ob.settings || {};
  const stream = ob.streamSettings || {};
  const tag = ob.tag || null;

  let address, port, id, password, method, encryption, flow, vmessSecurity, auth;

  if (Array.isArray(settings.vnext) && settings.vnext.length) {
    // Стандартный Xray VLESS/VMess
    const v = settings.vnext[0];
    const u = (v.users && v.users[0]) || {};
    address = v.address;
    port = v.port;
    id = u.id;
    encryption = u.encryption;
    flow = u.flow;
    vmessSecurity = u.security;
    auth = u.auth;
  } else if (Array.isArray(settings.servers) && settings.servers.length) {
    // Стандартный Xray Trojan/SS/TUIC/Hysteria
    const s = settings.servers[0];
    address = s.address;
    port = s.port;
    password = s.password;
    id = s.id || s.uuid;
    method = s.method;
    auth = s.auth;
    flow = s.flow;
  } else {
    // Flattened variant
    address = settings.address;
    port = settings.port;
    id = settings.id || settings.uuid;
    password = settings.password;
    method = settings.method;
    encryption = settings.encryption;
    flow = settings.flow;
    vmessSecurity = settings.security;
    auth = settings.auth;
  }

  if (!address || !port) return null;

  // Транспорт: `network` или (в flattened формате) `method`
  const netRaw = stream.network || stream.method || 'tcp';
  const transport = {
    kind: parseTransportKind(netRaw),
    path: null,
    host: null,
    serviceName: null,
    mode: null,
    headerType: null,
    seed: null,
  };

  const ws = stream.wsSettings;
  if (ws) {
    transport.path = ws.path || null;
    let wsHost = ws.host;
    if (!wsHost && ws.headers) {
      wsHost = ws.headers.Host || ws.headers.host;
      if (Array.isArray(wsHost)) wsHost = wsHost[0];
    }
    transport.host = wsHost || null;
  }
  const grpc = stream.grpcSettings;
  if (grpc) {
    transport.serviceName = grpc.serviceName || null;
    transport.mode = grpc.multiMode ? 'multi' : null;
    if (grpc.authority) transport.host = grpc.authority;
  }
  const xhttp = stream.xhttpSettings;
  if (xhttp) {
    transport.path = xhttp.path || null;
    transport.host = xhttp.host || null;
    transport.mode = xhttp.mode || null;
  }
  const hu = stream.httpupgradeSettings;
  if (hu) {
    transport.path = hu.path || null;
    transport.host = hu.host || null;
  }
  const tcp = stream.tcpSettings;
  if (tcp && tcp.header && tcp.header.type) transport.headerType = tcp.header.type;
  const kcp = stream.kcpSettings;
  if (kcp) {
    transport.headerType = kcp.headerType || null;
    transport.seed = kcp.seed || null;
  }
  const quic = stream.quicSettings;
  if (quic) {
    transport.headerType = quic.security || null;
    transport.seed = quic.key || null;
  }

  const security = parseSecurity(stream.security || 'none');

  let node;
  switch (protocol) {
    case 'vless': {
      if (!id) return null;
      node = new Node(Protocol.Vless, address, port);
      node.uuid = id;
      node.flow = flow || null;
      if (encryption && encryption.toLowerCase() !== 'none') node.extra.encryption = encryption;
      break;
    }
    case 'vmess': {
      if (!id) return null;
      node = new Node(Protocol.Vmess, address, port);
      node.uuid = id;
      if (vmessSecurity && vmessSecurity !== 'auto') node.extra.scy = vmessSecurity;
      break;
    }
    case 'trojan': {
      if (!password) return null;
      node = new Node(Protocol.Trojan, address, port);
      node.password = password;
      break;
    }
    case 'shadowsocks':
    case 'ss': {
      if (!method || !password) return null;
      node = new Node(Protocol.Shadowsocks, address, port);
      node.method = method;
      node.password = password;
      break;
    }
    case 'hysteria':
    case 'hysteria2':
    case 'hy2': {
      const pw = auth || password;
      if (!pw) return null;
      node = new Node(Protocol.Hysteria2, address, port);
      node.password = pw;
      break;
    }
    case 'socks':
    case 'http':
    case 'wireguard':
      return null;
    default:
      return null;
  }

  node.transport = transport;
  node.security = security;
  node.label = tag || remarks || null;

  if (security === Security.Reality) {
    const reality = stream.realitySettings || {};
    node.sni = reality.serverName || null;
    node.fingerprint = reality.fingerprint || null;
    // publicKey — стандарт; password — вариант (flattened JSON).
    node.publicKey = reality.publicKey || reality.password || null;
    node.shortId = reality.shortId || null;
    node.spiderX = reality.spiderX || null;
  } else if (security !== Security.None) {
    const tls = stream.tlsSettings || {};
    node.sni = tls.serverName || null;
    node.fingerprint = tls.fingerprint || null;
    if (Array.isArray(tls.alpn)) node.alpn = tls.alpn.slice();
    node.allowInsecure = !!(tls.allowInsecure || tls.skipCertVerify);
  }

  return node;
}

// ---------- parse_body ----------

export function parseBody(text) {
  const body = String(text).trim();
  if (!body) return [];

  // 1. Plain links (построчно)
  if (body.includes('://')) {
    const nodes = [];
    for (const line of body.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;
      if (!trimmed.includes('://')) continue;
      try { nodes.push(parseLink(trimmed)); }
      catch { /* skip bad line */ }
    }
    if (nodes.length) return nodes;
  }

  // 2. Base64 (от links или JSON)
  const decoded = b64Decode(body);
  if (decoded && decoded !== body && decoded.length > 0) {
    const t = decoded.trim();
    if (t.includes('://') || t.startsWith('[') || t.startsWith('{')) {
      const r = parseBody(decoded);
      if (r.length) return r;
    }
  }

  // 3. JSON
  try {
    const parsed = JSON.parse(body);

    // 3a. Массив
    if (Array.isArray(parsed)) {
      // Сначала — как массив link-строк
      const stringNodes = [];
      for (const item of parsed) {
        if (typeof item === 'string') {
          try { stringNodes.push(parseLink(item)); } catch {}
        }
      }
      if (stringNodes.length) return stringNodes;

      // Затем — как массив Xray-конфигов (sub JSON формат)
      const configNodes = [];
      for (const item of parsed) {
        if (!item || typeof item !== 'object') continue;
        const remarks = item.remarks || null;

        // Формат: { remarks, inbounds, outbounds: [...] }
        if (Array.isArray(item.outbounds) && item.outbounds.length) {
          for (const ob of item.outbounds) {
            try {
              const n = parseXrayOutbound(ob, remarks);
              if (n) configNodes.push(n);
            } catch { /* skip bad outbound */ }
          }
        }
        // Fallback: одиночный объект с protocol на верхнем уровне
        else if (item.protocol) {
          try {
            const n = parseXrayOutbound(item, remarks);
            if (n) configNodes.push(n);
          } catch { /* skip */ }
        }
      }
      if (configNodes.length) return configNodes;
    }
    // 3b. Одиночный Xray-конфиг: { outbounds: [...] }
    else if (parsed && typeof parsed === 'object' && Array.isArray(parsed.outbounds)) {
      const remarks = parsed.remarks || null;
      const configNodes = [];
      for (const ob of parsed.outbounds) {
        try {
          const n = parseXrayOutbound(ob, remarks);
          if (n) configNodes.push(n);
        } catch {}
      }
      if (configNodes.length) return configNodes;
    }
  } catch {}

  return [];
}

// ---------- IpMatcher ----------

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function parseIPv4Cidr(s) {
  const [ip, bitsStr] = s.split('/');
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip || '')) return null;
  const bits = Number(bitsStr);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const network = ipv4ToInt(ip) & mask;
  return { kind: 'v4', network, mask, bits };
}

function isIPv4(ip) { return /^\d+\.\d+\.\d+\.\d+$/.test(ip); }
function isIPv6(ip) { return ip.includes(':') && !ip.startsWith('['); }

export class IpMatcher {
  constructor(entry) { this.entry = entry; }
  static parse(input) {
    const s = String(input || '').trim();
    if (!s) throw NError.parse('empty ip/cidr');
    if (isIPv4(s) || isIPv6(s)) return new IpMatcher({ kind: 'single', value: s });
    const cidr4 = parseIPv4Cidr(s);
    if (cidr4) return new IpMatcher(cidr4);
    throw NError.parse(`bad ip/cidr: ${s}`);
  }
  matches(ip) {
    const addr = String(ip || '').trim();
    if (this.entry.kind === 'single') return this.entry.value === addr;
    if (this.entry.kind === 'v4') {
      if (!isIPv4(addr)) return false;
      const v = ipv4ToInt(addr);
      return ((v & this.entry.mask) >>> 0) === this.entry.network;
    }
    return false;
  }
}
