// Ported from v2keylib/src/config/xray.rs (render / outbound_body / stream_settings).

import { Node, Protocol, Security } from './v2keylib.js';
import { NError } from './error.js';

function splitList(raw) { return String(raw || '').split(',').map(s => s.trim()).filter(Boolean); }

export function outboundBody(node) {
  if (node.protocol === Protocol.Wireguard) throw NError.unsupported('wireguard');

  let protocol, settings;
  switch (node.protocol) {
    case Protocol.Vless:
    case Protocol.Vmess: {
      const user = { id: node.uuid || '' };
      if (node.protocol === Protocol.Vless) {
        user.encryption = node.extra.encryption || 'none';
        if (node.flow) user.flow = node.flow;
      } else {
        user.alterId = 0;
        user.security = node.extra.scy || 'auto';
      }
      protocol = node.protocol;
      settings = { vnext: [{ address: node.address, port: node.port, users: [user] }] };
      break;
    }
    case Protocol.Trojan:
      protocol = 'trojan';
      settings = { servers: [{ address: node.address, port: node.port, password: node.password || '' }] };
      break;
    case Protocol.Hysteria2:
      protocol = 'hysteria';
      settings = { address: node.address, port: node.port, version: 2 };
      break;
    case Protocol.Tuic:
    case Protocol.Hysteria:
    case Protocol.AnyTLS: {
      const server = { address: node.address, port: node.port };
      if (node.password) server.password = node.password;
      if (node.uuid) server.uuid = node.uuid;
      if (node.portHopping) server.ports = node.portHopping;
      if (node.obfs) server.obfs = node.obfs;
      protocol = node.protocol;
      settings = { servers: [server] };
      break;
    }
    case Protocol.Shadowsocks:
      protocol = 'shadowsocks';
      settings = { servers: [{
        address: node.address,
        port: node.port,
        method: node.method || '',
        password: node.password || '',
      }] };
      break;
    default:
      throw NError.unsupported(`outbound ${node.protocol}`);
  }

  return {
    protocol,
    settings,
    streamSettings: streamSettings(node),
  };
}

export function streamSettings(node) {
  const s = {};
  const hysteria2 = node.protocol === Protocol.Hysteria2;
  if (hysteria2) s.network = 'hysteria';
  else if (node.transport.kind !== 'tcp') s.network = node.transport.kind;
  s.security = node.security;

  if (node.security === Security.Reality) {
    const reality = {
      serverName: node.effectiveSni() || '',
      fingerprint: node.fingerprint || 'chrome',
    };
    if (node.publicKey) reality.publicKey = node.publicKey;
    if (node.shortId) reality.shortId = node.shortId;
    if (node.spiderX) reality.spiderX = node.spiderX;
    s.realitySettings = reality;
  } else if (node.security !== Security.None) {
    const tls = { serverName: node.effectiveSni() || '' };
    if (node.alpn.length) tls.alpn = node.alpn;
    if (node.fingerprint) tls.fingerprint = node.fingerprint;
    if (node.allowInsecure) tls.allowInsecure = true;
    s.tlsSettings = tls;
  }

  if (hysteria2) {
    const hyst = { version: 2 };
    if (node.password) hyst.auth = node.password;
    s.hysteriaSettings = hyst;
    const masks = [];
    if (node.obfs && node.obfs.toLowerCase() === 'salamander') {
      masks.push({ type: 'salamander', settings: { password: node.extra['obfs-password'] || '' } });
    }
    if (node.portHopping) {
      masks.push({ type: 'udphop', settings: { remotePorts: node.portHopping } });
    }
    if (masks.length) s.finalmask = { udp: masks };
  }

  switch (node.transport.kind) {
    case 'ws': {
      const ws = { path: node.transport.path || '/' };
      if (node.transport.host) ws.headers = { Host: node.transport.host };
      s.wsSettings = ws;
      break;
    }
    case 'httpupgrade': {
      const hu = { path: node.transport.path || '/' };
      if (node.transport.host) hu.host = node.transport.host;
      s.httpupgradeSettings = hu;
      break;
    }
    case 'xhttp': {
      const x = {};
      if (node.transport.raw) {
        try { Object.assign(x, JSON.parse(node.transport.raw)); } catch {}
      }
      x.path = node.transport.path || '/';
      if (node.transport.host) x.host = node.transport.host;
      x.mode = node.transport.mode || 'auto';
      s.xhttpSettings = x;
      break;
    }
    case 'grpc': {
      s.grpcSettings = {
        serviceName: node.transport.serviceName || '',
        multiMode: node.transport.mode === 'multi',
      };
      if (node.transport.host) s.grpcSettings.authority = node.transport.host;
      break;
    }
    case 'kcp': {
      s.kcpSettings = { headerType: node.transport.headerType || 'none' };
      if (node.transport.seed) s.kcpSettings.seed = node.transport.seed;
      break;
    }
    case 'quic': {
      s.quicSettings = { security: node.transport.headerType || 'none' };
      if (node.transport.seed) s.quicSettings.key = node.transport.seed;
      break;
    }
    case 'tcp': {
      if (!hysteria2 && node.transport.headerType && node.transport.headerType !== 'none') {
        s.tcpSettings = {
          header: {
            type: node.transport.headerType,
            request: {
              method: 'GET',
              path: [node.transport.path || '/'],
              headers: { Host: [node.transport.host || ''] },
            },
          },
        };
      }
      break;
    }
    default: break;
  }

  return s;
}

export function renderXrayConfig(nodes, balancer = null) {
  if (!nodes.length) throw NError.render('no nodes');
  const labels = nodes.map((n, i) => (n.label && n.label.length ? n.label : `${n.protocol}-${i}`));

  const seen = new Set();
  const tags = nodes.map((n, i) => {
    let base = labels[i];
    let tag = base;
    let k = 1;
    while (seen.has(tag)) tag = `${base}-${k++}`;
    seen.add(tag);
    return tag;
  });

  const outbounds = [];
  for (let i = 0; i < nodes.length; i++) {
    const ob = outboundBody(nodes[i]);
    ob.tag = tags[i];
    outbounds.push(ob);
  }

  const cfg = {
    log: { loglevel: 'warning' },
    outbounds: outbounds.slice(),
  };

  if (balancer) {
    const spec = {
      tag: balancer.name,
      selector: tags.slice(),
      fallbackTag: balancer.fallback || tags[0],
      strategy: { type: balancer.kind },
    };
    if (balancer.url || balancer.interval) {
      spec.strategy.settings = {
        probeURL: balancer.url || 'https://www.gstatic.com/generate_204',
        probeInterval: `${balancer.interval || 300}s`,
      };
    }
    cfg.routing = {
      domainStrategy: 'AsIs',
      balancers: [spec],
      rules: [{ type: 'field', balancerTag: balancer.name, network: 'tcp,udp' }],
    };
    cfg.outbounds.push({ tag: 'direct', protocol: 'freedom', settings: { domainStrategy: 'UseIP' } });
  } else {
    cfg.outbounds.push({ tag: 'direct', protocol: 'freedom' });
  }

  return JSON.stringify(cfg, null, 2);
}

// Chaining-режим: sockopt.dialerProxy (старый, более совместимый с Reality).
// proxySettings.tag не работает в Xray v26.x для Reality-в-Reality (exit 23).
//
// ВАЖНО: outbound "proxy" должен идти ПЕРВЫМ в массиве — Xray без routing
// направляет весь трафик из inbound в первый outbound. Раньше upstream был
// первым → трафик шёл напрямую через upstream, кандидат вообще не участвовал
// (exit IP у всех кандидатов был один и тот же — exit IP апстрима).
// Теперь proxy первым (default), upstream вторым (только для dialerProxy),
// плюс явный routing rule — defense in depth.
export function probeConfig(node, socksPort, upstreamNode = null) {
  const outbound = outboundBody(node);
  outbound.tag = 'proxy';

  const outbounds = [];

  if (upstreamNode) {
    // dialerProxy: TCP-соединение к серверу candidate идёт через outbound "upstream".
    const ss = { ...(outbound.streamSettings || {}) };
    ss.sockopt = { ...(ss.sockopt || {}), dialerProxy: 'upstream' };
    outbound.streamSettings = ss;

    // proxy ПЕРВЫМ — default outbound для трафика из socks inbound.
    // upstream ВТОРЫМ — используется только для dialing'а до server'а proxy
    // (через dialerProxy на proxy.streamSettings.sockopt).
    outbounds.push(outbound);

    const upstream = outboundBody(upstreamNode);
    upstream.tag = 'upstream';
    outbounds.push(upstream);
  } else {
    outbounds.push(outbound);
  }

  outbounds.push({ tag: 'direct', protocol: 'freedom' });

  const cfg = {
    log: { loglevel: 'warning' },
    inbounds: [{
      tag: 'in',
      listen: '127.0.0.1',
      port: socksPort,
      protocol: 'socks',
      settings: { auth: 'noauth', udp: false },
    }],
    outbounds,
  };

  // Явный routing — не полагаемся на порядок outbounds.
  // Весь трафик из inbound → outboundTag "proxy" → дальше dialerProxy → "upstream".
  if (upstreamNode) {
    cfg.routing = {
      domainStrategy: 'AsIs',
      rules: [
        { type: 'field', network: 'tcp,udp', outboundTag: 'proxy' },
      ],
    };
  }

  return cfg;
}
