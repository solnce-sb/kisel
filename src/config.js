import fs from 'node:fs';
import TOML from '@iarna/toml';
import { NError } from './error.js';
import { Settings } from './settings.js';

export function loadConfig(p) {
  let text;
  try { text = fs.readFileSync(p, 'utf8'); }
  catch (e) { throw NError.io(p, e); }
  let raw;
  try { raw = TOML.parse(text); }
  catch (e) { throw NError.config(`${p}: ${e.message}`); }
  return intoSettings(raw);
}

export function intoSettings(raw) {
  const s = new Settings();
  const L = raw.limits || {};
  const T = raw.thresholds || {};
  const I = raw.identity || {};
  const U = raw.upstream || {};
  const V = raw.verify || {};
  const B = raw.blacklist || {};
  const F = raw.fat || {};
  if (L.max_nodes > 0) s.maxNodes = L.max_nodes;
  if (L.per_source) s.perSource = L.per_source;
  if (L.max_sources) s.maxSources = L.max_sources;
  if (L.concurrency) s.concurrency = L.concurrency;
  if (L.speed_concurrency) s.speedConcurrency = L.speed_concurrency;
  if (L.fetch_concurrency) s.fetchConcurrency = L.fetch_concurrency;
  if (L.retry_dead) s.retryDead = L.retry_dead;
  if (T.speed_mbps > 0) s.thresholdMbps = T.speed_mbps;
  if (T.node_timeout_secs > 0) s.nodeTimeout = T.node_timeout_secs * 1000;
  if (T.exit_timeout_secs > 0) s.exitTimeout = T.exit_timeout_secs * 1000;
  if (T.speed_timeout_secs > 0) s.speedTimeout = T.speed_timeout_secs * 1000;
  if (T.speed_bytes > 0) s.speedBytes = T.speed_bytes;
  if (T.max_latency_ms != null) s.maxLatencyMs = T.max_latency_ms;
  if (I.name && I.name.trim()) s.name = I.name.trim();
  if (I.announce && I.announce.trim()) s.announce = I.announce.trim();
  if (I.sni_file && I.sni_file.trim()) s.sniFile = I.sni_file.trim();

  if (Array.isArray(U.proxies)) {
    s.upstreamProxies = U.proxies.map(x => String(x).trim()).filter(Boolean);
  } else if (U.proxy && String(U.proxy).trim()) {
    s.upstreamProxies = [String(U.proxy).trim()];
  }

  if (typeof V.enabled === 'boolean') s.verifyEnabled = V.enabled;
  if (Array.isArray(V.proxies)) {
    s.verifyProxies = V.proxies.map(x => String(x).trim()).filter(Boolean);
  } else if (V.proxy && String(V.proxy).trim()) {
    s.verifyProxies = [String(V.proxy).trim()];
  }

  if (typeof B.auto === 'boolean') s.autoBlacklistEnabled = B.auto;

  // NEW: [fat] enabled
  if (typeof F.enabled === 'boolean') s.fatEnabled = F.enabled;

  return s;
}
