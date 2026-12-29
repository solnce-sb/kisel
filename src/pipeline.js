import path from 'node:path';
import fs from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { Outcome, Status, Checked } from './models.js';
import { NError } from './error.js';
import { loadSources, parseSources, fetchTelegramChannel, loadTelegramChannels } from './sources.js';
import { fetchSubscription, FetchOptions } from './subscription.js';
import { parseBody, parseLink, Protocol } from './v2keylib.js';
import { dedup, dedupByEndpoint, cleanStubs, dropIps, keepPorts, keepProtocols } from './filter.js';
import { Blacklist, entryHit, exitHit, resolveAll } from './blacklist.js';
import { Xray, Tunnel, baselineSpeed, exitIpViaSocks } from './tunnel.js';
import { renderAll } from './v2keylib.js';
import { renderXrayConfig } from './xray.js';
import { writeText, readText, fileExists } from './util.js';
import { cleanLabel } from './naming.js';
import { loadSni, generateVariants } from './outputs.js';

const MAX_SOURCE_ATTEMPTS = 3;
const RETRY_DELAY_MS = 40_000;

const LATENCY_URL_FALLBACKS = [
  'https://www.gstatic.com/generate_204',
  'https://cp.cloudflare.com/generate_204',
];

const PROGRESS_FILE = 'progress.json';
const AUTO_BLACKLIST_FILE = 'blacklist_auto.txt';
const AUTO_TIMEOUT_FILE = 'auto_timeout.txt';   // NEW
let _lastProgressWrite = 0;

let effectiveLatencyUrls = null;

function redactUrl(u) {
  if (!u) return '';
  try {
    const p = new URL(u);
    return `${p.protocol}//${p.host}/...`;
  } catch {
    return '[invalid url]';
  }
}

function shortHost(u) {
  try { return new URL(u).host; } catch { return String(u).slice(0, 40); }
}

function writeProgress(outDir, data) {
  const now = Date.now();
  if (now - _lastProgressWrite < 250 && !data._force) return;
  _lastProgressWrite = now;
  const { _force, ...rest } = data;
  try {
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, PROGRESS_FILE), JSON.stringify({ ...rest, updatedAt: now }));
  } catch {}
}

function extractRefusedIp(stderr) {
  if (!stderr) return null;
  const patterns = [
    /dial\s+(?:tcp|udp)\s+\[([0-9a-fA-F:]+)\]:\d+.*?(?:connection refused|no route to host|network is unreachable|host is down)/i,
    /dial\s+(?:tcp|udp)\s+([0-9a-fA-F.:]+):\d+.*?(?:connection refused|no route to host|network is unreachable|host is down)/i,
  ];
  for (const re of patterns) {
    const m = stderr.match(re);
    if (m) return m[1];
  }
  return null;
}

function detectRealityCertError(stderr) {
  if (!stderr) return false;
  return /REALITY:\s*received real certificate/i.test(stderr);
}

function appendAutoBlacklist(outDir, ip) {
  if (!ip) return false;
  try {
    fs.mkdirSync(outDir, { recursive: true });
    const p = path.join(outDir, AUTO_BLACKLIST_FILE);
    let existing = '';
    try { existing = fs.readFileSync(p, 'utf8'); } catch {}
    const entries = existing.split('\n').map(l => l.trim()).filter(Boolean);
    if (entries.includes(ip)) return false;
    const add = (existing.endsWith('\n') || !existing ? '' : '\n') + ip + '\n';
    fs.appendFileSync(p, add);
    return true;
  } catch { return false; }
}

// NEW: auto-timeout запись (только для fat)
function appendAutoTimeout(outDir, ip) {
  if (!ip) return false;
  try {
    fs.mkdirSync(outDir, { recursive: true });
    const p = path.join(outDir, AUTO_TIMEOUT_FILE);
    let existing = '';
    try { existing = fs.readFileSync(p, 'utf8'); } catch {}
    const entries = existing.split('\n').map(l => l.trim()).filter(Boolean);
    if (entries.includes(ip)) return false;
    const add = (existing.endsWith('\n') || !existing ? '' : '\n') + ip + '\n';
    fs.appendFileSync(p, add);
    return true;
  } catch { return false; }
}

// NEW: загрузка auto_timeout в Set
function loadAutoTimeout(outDir) {
  const set = new Set();
  try {
    const p = path.join(outDir, AUTO_TIMEOUT_FILE);
    if (!fs.existsSync(p)) return set;
    const text = fs.readFileSync(p, 'utf8');
    for (const line of text.split('\n')) {
      const t = line.trim();
      if (t && !t.startsWith('#')) set.add(t);
    }
  } catch {}
  return set;
}

function filterStderr(raw) {
  if (!raw) return { errors: [], tcpAccepted: 0, total: 0 };
  const lines = raw.split('\n').map(l => l.trim()).filter(Boolean);
  const errors = [];
  let tcpAccepted = 0;
  for (const l of lines) {
    if (/accepted tcp:/i.test(l)) { tcpAccepted++; continue; }
    if (/Reading config:|Xray \S+ \(Xray|unified platform|^Xray \d+\.\d+\.\d+/i.test(l)) continue;
    const isInfo = /\[Info\]/.test(l);
    const isWarningPlus = /\[Warning\]|\[Error\]|\[Fatal\]/.test(l);
    const hasErrorKeyword = /fail|refused|timeout|EOF|reset by peer|dial |handshake|invalid|panic|fatal|rejected/i.test(l);
    if (isInfo && !hasErrorKeyword) continue;
    if (isWarningPlus || hasErrorKeyword) errors.push(l);
  }
  return { errors, tcpAccepted, total: lines.length };
}

function appendProbeLog(outDir, info) {
  try {
    fs.mkdirSync(outDir, { recursive: true });
    const { cand, outcomeKind, outcomeReason, latency, exit, mbps, openError, stderr } = info;
    const n = cand.node;
    const lines = [];
    const srcLabel = /^https?:\/\//.test(cand.source) ? redactUrl(cand.source) : cand.source;
    const fatTag = cand.isFat ? ' [FAT]' : '';
    lines.push(`[${new Date().toISOString()}] ${n.protocol}://${n.address}:${n.port} sec=${n.security} sni=${n.sni || n.effectiveSni() || '-'} flow=${n.flow || '-'} kind=${n.transport?.kind || '-'} src=${srcLabel}${fatTag}`);
    lines.push(`  outcome: ${outcomeKind}${outcomeReason ? ' — ' + outcomeReason : ''}`);
    if (latency != null) lines.push(`  latency: ${latency}ms`);
    if (exit) lines.push(`  exit: ${exit.ip}${exit.country ? ' (' + exit.country + ')' : ''}`);
    if (mbps != null) lines.push(`  speed: ${mbps.toFixed(1)} Mbit/s`);
    if (openError) lines.push(`  error: ${openError}`);
    if (stderr && (outcomeKind === 'dead' || openError)) {
      const { errors, tcpAccepted, total } = filterStderr(stderr);
      if (errors.length > 0 || tcpAccepted > 0) {
        const meta = [];
        if (tcpAccepted > 0) meta.push(`${tcpAccepted} tcp accepted`);
        if (errors.length > 0) meta.push(`${errors.length} error lines`);
        meta.push(`${total} total`);
        lines.push(`  xray: ${meta.join(', ')}`);
        for (const l of errors.slice(0, 8)) lines.push('    ' + l);
        if (errors.length > 8) lines.push(`    ... and ${errors.length - 8} more`);
      }
    }
    lines.push('');
    fs.appendFileSync(path.join(outDir, 'probe.log'), lines.join('\n'));
  } catch {}
}

async function preflightProxies({ candidates, xray, settings, label, latencyUrlsBase }) {
  const logLines = [`[${new Date().toISOString()}] ${label} — ${candidates.length} candidate(s)`];
  let selected = null;
  let lastError = null;
  let lastStderr = '';

  for (let i = 0; i < candidates.length; i++) {
    const cand = candidates[i];
    const tag = `${cand.protocol}://${cand.address}:${cand.port}`;
    logLines.push(`  [${i + 1}/${candidates.length}] ${tag}`);
    let testTunnel = null;
    try {
      testTunnel = await withTimeout(
        Tunnel.open(cand, xray),
        30_000,
        () => new Error(`${label.toLowerCase()} open timeout`),
        (late) => { try { late && typeof late.close === 'function' && late.close(); } catch {} }
      );
      const exit = await testTunnel.exitIp(10_000);
      logLines.push(`      exit: ${exit ? exit.ip + (exit.country ? ' (' + exit.country + ')' : '') : 'null'}`);
      if (!exit || !exit.ip) throw new Error('no exit ip');

      const urls = [...new Set([settings.latencyUrl, ...latencyUrlsBase].filter(Boolean))];
      const working = [];
      for (const u of urls) {
        const lat = await testTunnel.latency(u, 1_000_000, 8000);
        logLines.push(`      latency (${shortHost(u)}): ${lat != null ? lat + 'ms' : 'FAIL'}`);
        if (lat != null) working.push(u);
      }
      if (working.length === 0) throw new Error('no latency to any URL');

      const order = [...new Set([...working, ...urls])];
      logLines.push(`      effective order: ${order.map(shortHost).join(' > ')}`);

      selected = { node: cand, latencyOrder: order, exit };
      if (!settings.quiet) {
        console.error(`${label.toLowerCase()} selected: [${i + 1}/${candidates.length}] ${tag}, exit ${exit.ip}${exit.country ? ' (' + exit.country + ')' : ''}, latency ${shortHost(order[0])}=${working.length}/${urls.length} URLs work`);
      }
      break;
    } catch (e) {
      lastError = e;
      lastStderr = testTunnel ? testTunnel.getStderr() : '';
      logLines.push(`      ERROR: ${e.message || e}`);
      if (!settings.quiet) {
        console.error(`${label.toLowerCase()} candidate ${i + 1}/${candidates.length} failed: ${e.message || e}`);
      }
    } finally {
      if (testTunnel) testTunnel.close();
    }
  }

  if (!selected && lastStderr) {
    const { errors, tcpAccepted, total } = filterStderr(lastStderr);
    if (errors.length > 0 || tcpAccepted > 0) {
      const meta = [];
      if (tcpAccepted > 0) meta.push(`${tcpAccepted} tcp accepted`);
      if (errors.length > 0) meta.push(`${errors.length} error lines`);
      meta.push(`${total} total`);
      logLines.push(`  last candidate stderr: ${meta.join(', ')}`);
      for (const l of errors.slice(0, 8)) logLines.push('    ' + l);
    }
  }

  return { selected, logLines, lastError };
}

function interleaveGroups(groups) {
  const out = [];
  const maxLen = groups.reduce((m, g) => Math.max(m, g.length), 0);
  for (let i = 0; i < maxLen; i++) for (const g of groups) if (i < g.length) out.push(g[i]);
  return out;
}

export async function run(settings) {
  const outcome = new Outcome();
  outcome.startedAt = Date.now();
  const started = Date.now();

  effectiveLatencyUrls = null;

  try {
    fs.mkdirSync(settings.outDir, { recursive: true });
    fs.writeFileSync(path.join(settings.outDir, 'probe.log'), `# Kisel probe log — run started ${new Date().toISOString()}\n\n`);
  } catch {}

  let upstreamCandidates = [];
  if (settings.upstreamProxies && settings.upstreamProxies.length) {
    for (let i = 0; i < settings.upstreamProxies.length; i++) {
      const rawUrl = settings.upstreamProxies[i];
      try {
        const parsed = parseLink(rawUrl);
        upstreamCandidates.push(parsed);
        if (!settings.quiet) {
          console.error(`upstream candidate ${i + 1}/${settings.upstreamProxies.length}: ${parsed.protocol}://${parsed.address}:${parsed.port}`);
        }
      } catch (e) {
        if (!settings.quiet) {
          console.error(`upstream candidate ${i + 1}/${settings.upstreamProxies.length}: INVALID (${e.message}) — skipped`);
        }
      }
    }
    if (upstreamCandidates.length === 0) {
      if (!settings.quiet) console.error(`upstream: all ${settings.upstreamProxies.length} candidates invalid — running direct`);
    }
  }
  let upstreamNode = null;

  let verifyCandidates = [];
  if (settings.verifyEnabled && settings.verifyProxies && settings.verifyProxies.length) {
    for (let i = 0; i < settings.verifyProxies.length; i++) {
      const rawUrl = settings.verifyProxies[i];
      try {
        const parsed = parseLink(rawUrl);
        verifyCandidates.push(parsed);
        if (!settings.quiet) {
          console.error(`verify candidate ${i + 1}/${settings.verifyProxies.length}: ${parsed.protocol}://${parsed.address}:${parsed.port}`);
        }
      } catch (e) {
        if (!settings.quiet) {
          console.error(`verify candidate ${i + 1}/${settings.verifyProxies.length}: INVALID (${e.message}) — skipped`);
        }
      }
    }
  }

  if (settings.dryRun && settings.quiet === false) console.error('dry-run: no network calls will be made');

  writeProgress(settings.outDir, {
    status: 'running', phase: 'fetching',
    sourcesTotal: 0, sourcesDone: 0,
    probed: 0, probedTotal: 0,
    published: 0, dead: 0, blacklisted: 0, tooSlow: 0,
    _force: true,
  });

  // ===== NEW: fat sources =====
  let fatSources = [];
  if (settings.fatEnabled && settings.fatSourcesInline) {
    try {
      fatSources = parseSources(settings.fatSourcesInline, 'FAT_SOURCES_LIST');
      if (!settings.quiet) console.error(`fat sources: ${fatSources.length} loaded from FAT_SOURCES_LIST env`);
    } catch (e) {
      if (!settings.quiet) console.error(`fat sources (FAT_SOURCES_LIST): ${e.message}`);
    }
  } else if (settings.fatEnabled && !settings.fatSourcesInline) {
    if (!settings.quiet) console.error('fat: enabled but FAT_SOURCES_LIST not set — skipping fat');
  } else if (!settings.fatEnabled) {
    if (!settings.quiet) console.error('fat: disabled ([fat] enabled = false)');
  }
  outcome.fatSourceCount = fatSources.length;

  // ===== normal sources =====
  let normalSources = [];
  if (settings.sourcesInline) {
    try {
      normalSources = parseSources(settings.sourcesInline, 'SOURCES_LIST');
      if (!settings.quiet) console.error(`sources: ${normalSources.length} loaded from SOURCES_LIST env (secret)`);
    } catch (e) { if (!settings.quiet) console.error(`sources (SOURCES_LIST): ${e.message}`); }
  } else {
    try { normalSources = loadSources(settings.sources); }
    catch (e) { if (!settings.quiet) console.error(`sources: ${e.message}`); }
  }
  if (settings.maxSources > 0) normalSources = normalSources.slice(0, settings.maxSources);

  // Combine + fetch (fat first, then normal)
  const allSourcesCombined = [...fatSources, ...normalSources];
  writeProgress(settings.outDir, {
    status: 'running', phase: 'fetching',
    sourcesTotal: allSourcesCombined.length, sourcesDone: 0,
    probed: 0, probedTotal: 0,
    published: 0, dead: 0, blacklisted: 0, tooSlow: 0,
    _force: true,
  });
  if (allSourcesCombined.length === 0 && !settings.dryRun) {
    if (!settings.quiet) console.error('no sources configured — keeping previous sub/default untouched');
    return { outcome, stats: [], files: collectFiles(settings), sourcesTotal: 0, sourcesUsed: 0, duplicates: 0, truncated: 0 };
  }

  const fetchOpts = new FetchOptions();
  const fetchConcurrency = settings.fetchConcurrency || 8;
  const stats = [];

  const fetchOne = async (src) => fetchSourceWithRetry(src, fetchOpts, settings);

  const channels = loadTelegramChannels(settings.tg);
  const tgResults = [];
  for (const ch of channels) {
    const r = await fetchTelegramChannel(ch, fetchOpts);
    if (r.error) continue;
    const nodes = [];
    for (const link of r.links) { try { nodes.push(parseLink(link)); } catch {} }
    if (nodes.length) tgResults.push({ entry: { name: `tg:${ch}`, url: `t.me/${ch}` }, nodes, rawLinks: r.links.length, error: null, tookMs: 0 });
  }

  const allSources = [...allSourcesCombined, ...tgResults.map(r => r.entry)];
  const sourceResults = [];
  let idx = 0;
  await Promise.all(Array.from({ length: fetchConcurrency }).map(async () => {
    while (true) {
      const i = idx++;
      if (i >= allSourcesCombined.length) return;
      sourceResults[i] = await fetchOne(allSourcesCombined[i]);
    }
  }));

  for (const r of tgResults) sourceResults.push(r);

  try {
    const fetchLogLines = ['=== SOURCE FETCH ==='];
    fetchLogLines.push(`started: ${new Date(started).toISOString()}`);
    fetchLogLines.push(`done at: ${new Date().toISOString()} (elapsed ${Date.now() - started}ms)`);
    for (let k = 0; k < sourceResults.length; k++) {
      const r = sourceResults[k];
      const isFat = k < fatSources.length;
      fetchLogLines.push(`  ${isFat ? '[FAT] ' : ''}${r.entry.name}\t${redactUrl(r.entry.url)}\tlimit=${r.entry.limit || 0}\traw=${r.rawLinks}\tparsed=${r.nodes.length}\ttook=${r.tookMs}ms\t${r.error ? 'ERROR: ' + r.error : 'ok'}`);
    }
    fetchLogLines.push('');
    fs.appendFileSync(path.join(settings.outDir, 'probe.log'), fetchLogLines.join('\n') + '\n');
  } catch {}

  let totalCfg = 0, totalParsedCfg = 0;
  const fatGroups = [];
  const normalGroups = [];
  for (let k = 0; k < sourceResults.length; k++) {
    const r = sourceResults[k];
    const isFat = k < fatSources.length;
    totalCfg += r.rawLinks;
    totalParsedCfg += r.nodes.length;
    const stat = { name: r.entry.name, url: r.entry.url, limit: r.entry.limit || 0, isFat, rawLinks: r.rawLinks, parsed: r.nodes.length, unique: 0, alive: 0, passed: 0, error: r.error, fetchMs: r.tookMs };
    stats.push(stat);

    const limits = [];
    if (r.entry.limit > 0) limits.push(r.entry.limit);
    if (!isFat && settings.perSource > 0) limits.push(settings.perSource);
    const perSource = limits.length ? Math.min(r.nodes.length, ...limits) : r.nodes.length;

    const group = r.nodes.slice(0, perSource).map(n => ({ node: n, source: r.entry.name, isFat }));
    if (isFat) fatGroups.push(group);
    else normalGroups.push(group);
  }
  outcome.totalCfg = totalCfg;
  outcome.totalParsedCfg = totalParsedCfg;

  // Dedup fat first, then normal (dedup normal sees fat keys — no duplicates across)
  const seenFat = new Set();
  const fatCandidates = [];
  let fatDuplicates = 0;
  for (const c of interleaveGroups(fatGroups)) {
    const k = c.node.strictKey();
    if (seenFat.has(k)) fatDuplicates++;
    else { seenFat.add(k); fatCandidates.push(c); }
  }
  const seen = new Set(seenFat);
  const normalCandidates = [];
  let normalDuplicates = 0;
  for (const c of interleaveGroups(normalGroups)) {
    const k = c.node.strictKey();
    if (seen.has(k)) normalDuplicates++;
    else { seen.add(k); normalCandidates.push(c); }
  }

  outcome.fatCandidateCount = fatCandidates.length;
  outcome.normalCandidateCount = normalCandidates.length;

  const duplicates = fatDuplicates + normalDuplicates;
  const candidates = [...fatCandidates, ...normalCandidates];
  let truncated = 0;
  outcome.totalMergedCfg = candidates.length;

  // Chunks: fat chunks first, then normal chunks (each tagged by isFat already in candidate)
  const allChunks = [];
  if (fatCandidates.length > 0) {
    if (settings.maxNodes != null && settings.maxNodes > 0) {
      for (let i = 0; i < fatCandidates.length; i += settings.maxNodes) {
        allChunks.push(fatCandidates.slice(i, i + settings.maxNodes));
      }
    } else {
      allChunks.push(fatCandidates);
    }
  }
  if (normalCandidates.length > 0) {
    if (settings.maxNodes != null && settings.maxNodes > 0) {
      for (let i = 0; i < normalCandidates.length; i += settings.maxNodes) {
        allChunks.push(normalCandidates.slice(i, i + settings.maxNodes));
      }
    } else {
      allChunks.push(normalCandidates);
    }
  }

  if (settings.dryRun) {
    if (!settings.quiet) console.error(`dry-run: ${candidates.length} candidates after dedup (fat ${fatCandidates.length}, normal ${normalCandidates.length}; ${duplicates} dropped, in ${allChunks.length} chunks)`);
    writeProgress(settings.outDir, {
      status: 'done', phase: 'dry-run',
      sourcesTotal: allSources.length,
      sourcesDone: stats.filter(s => s.parsed > 0).length,
      totalParsedCfg: outcome.totalParsedCfg,
      candidates: candidates.length,
      chunksTotal: allChunks.length,
      probed: 0, probedTotal: candidates.length,
      published: 0, dead: 0, blacklisted: 0, tooSlow: 0,
      _force: true,
    });
    return { outcome, stats, files: collectFiles(settings), sourcesTotal: allSources.length, sourcesUsed: stats.filter(s => s.parsed > 0).length, duplicates, truncated };
  }

  const blacklist = Blacklist.load(settings.blacklist);
  let mergedBlacklist = blacklist;
  const autoPath = path.join(settings.outDir, AUTO_BLACKLIST_FILE);
  if (settings.autoBlacklistEnabled && fs.existsSync(autoPath)) {
    try {
      const autoB = Blacklist.load(autoPath);
      if (!autoB.isEmpty()) {
        mergedBlacklist = new Blacklist([...blacklist.entries, ...autoB.entries]);
        if (!settings.quiet) {
          console.error(`auto-blacklist: +${autoB.len()} entries from ${autoPath} (total ${mergedBlacklist.len()})`);
        }
      }
    } catch (e) {
      if (!settings.quiet) console.error(`auto-blacklist load failed: ${e.message}`);
    }
  } else if (!settings.autoBlacklistEnabled && !settings.quiet) {
    console.error('auto-blacklist: disabled ([blacklist] auto = false)');
  }

  // NEW: auto_timeout — только для fat
  let autoTimeoutSet = new Set();
  if (settings.fatEnabled && fatCandidates.length > 0) {
    autoTimeoutSet = loadAutoTimeout(settings.outDir);
    if (autoTimeoutSet.size > 0 && !settings.quiet) {
      console.error(`auto-timeout: ${autoTimeoutSet.size} IP(s) loaded — will be skipped for fat sources only`);
    }
  }

  const resolved = await resolveAll(candidates.map(c => c.node.address), 32);

  let xray = Xray.system();
  if (!xray) {
    try { xray = await Xray.fetch(); }
    catch (e) {
      if (!settings.quiet) console.error(`cannot get Xray: ${e.message} — keeping previous sub/default untouched`);
      return { outcome, stats, files: collectFiles(settings), sourcesTotal: allSources.length, sourcesUsed: stats.filter(s => s.parsed > 0).length, duplicates, truncated };
    }
  }
  try {
    outcome.xrayVersion = await xray.check();
    if (!settings.quiet) console.error(`xray: ${outcome.xrayVersion}`);
  } catch (e) {
    if (!settings.quiet) console.error(`xray check failed: ${e.message}`);
  }

  // ===== UPSTREAM PREFLIGHT =====
  if (upstreamCandidates.length > 0) {
    const pf = await preflightProxies({
      candidates: upstreamCandidates, xray, settings, label: 'UPSTREAM PREFLIGHT',
      latencyUrlsBase: LATENCY_URL_FALLBACKS,
    });
    if (pf.selected) {
      upstreamNode = pf.selected.node;
      effectiveLatencyUrls = pf.selected.latencyOrder;
    } else {
      outcome.upstreamFailed = true;
      outcome.upstreamError = pf.lastError ? (pf.lastError.message || String(pf.lastError)) : 'all upstream candidates failed';
      pf.logLines.push(`  decision: ALL CANDIDATES FAILED → fallback to direct`);
      if (!settings.quiet) {
        console.error(`all ${upstreamCandidates.length} upstream candidates failed (${outcome.upstreamError}), falling back to direct`);
      }
      upstreamNode = null;
      effectiveLatencyUrls = null;
    }
    try {
      fs.mkdirSync(settings.outDir, { recursive: true });
      fs.appendFileSync(path.join(settings.outDir, 'probe.log'), pf.logLines.join('\n') + '\n\n');
    } catch {}
  }

  if (settings.speedEnabled) {
    const b = await baselineSpeed(settings.speedUrls, settings.speedBytes, settings.speedTimeout);
    outcome.baselineMbps = b;
    outcome.thresholdMbps = settings.effectiveThreshold(b);
    if (!settings.quiet && b != null) console.error(`baseline: ${b.toFixed(1)} Mbit/s, threshold ${outcome.thresholdMbps.toFixed(1)}`);
  }

  let realIp = null;
  try {
    const r = await fetch('http://ip-api.com/json/?fields=query', { signal: AbortSignal.timeout(5000) });
    const j = await r.json();
    realIp = j.query || null;
    if (!settings.quiet && realIp) console.error(`real IP: ${realIp}`);
  } catch (e) {
    if (!settings.quiet) console.error(`cannot detect real IP: ${e.message}`);
  }

  const publish = [];
  const dead = [];
  const blacklisted = [];
  const tooSlow = [];
  const alive = [];
  const taken = new Set();
  const renamed = new Set();

  const concurrency = Math.max(1, settings.concurrency);
  let probedDone = 0;
  const probedTotal = allChunks.reduce((a, c) => a + c.length, 0);

  const latencyUrls = effectiveLatencyUrls || [...new Set([settings.latencyUrl, ...LATENCY_URL_FALLBACKS].filter(Boolean))];

  writeProgress(settings.outDir, {
    status: 'running', phase: 'probing',
    sourcesTotal: allSources.length,
    sourcesDone: stats.filter(s => s.parsed > 0).length,
    totalParsedCfg: outcome.totalParsedCfg,
    candidates: candidates.length,
    chunksTotal: allChunks.length,
    chunkCurrent: 0,
    probed: 0, probedTotal: probedTotal,
    published: 0, dead: 0, blacklisted: 0, tooSlow: 0,
    xrayVersion: outcome.xrayVersion,
    baselineMbps: outcome.baselineMbps,
    thresholdMbps: outcome.thresholdMbps,
    _force: true,
  });

  // ===== PROBE LOOP (fat chunks first, then normal) =====
  for (let chunkIndex = 0; chunkIndex < allChunks.length; chunkIndex++) {
    const chunk = allChunks[chunkIndex];
    const chunkIsFat = chunk[0]?.isFat === true;
    if (!settings.quiet && allChunks.length > 1) {
      console.error(`\n--- chunk ${chunkIndex + 1}/${allChunks.length} (${chunk.length} nodes${chunkIsFat ? ', FAT' : ''}) ---`);
    }

    let ci = 0;
    async function worker() {
      while (true) {
        const i = ci++;
        if (i >= chunk.length) return;
        const cand = chunk[i];
        probedDone++;
        writeProgress(settings.outDir, {
          status: 'running', phase: 'probing',
          sourcesTotal: allSources.length,
          sourcesDone: stats.filter(s => s.parsed > 0).length,
          totalParsedCfg: outcome.totalParsedCfg,
          candidates: candidates.length,
          chunksTotal: allChunks.length,
          chunkCurrent: chunkIndex + 1,
          probed: probedDone, probedTotal: probedTotal,
          published: publish.length, dead: dead.length,
          blacklisted: blacklisted.length, tooSlow: tooSlow.length,
          xrayVersion: outcome.xrayVersion,
          baselineMbps: outcome.baselineMbps,
          thresholdMbps: outcome.thresholdMbps,
        });
        if (!settings.quiet && (probedDone % 10 === 0 || probedDone === probedTotal)) {
          console.error('progress: ' + probedDone + '/' + probedTotal + ' started; published ' + publish.length + ', dead ' + dead.length + ', blacklisted ' + blacklisted.length + ', tooSlow ' + tooSlow.length);
        }

        // NEW: fat + auto_timeout skip
        if (cand.isFat && autoTimeoutSet.size > 0 && autoTimeoutSet.has(cand.node.address)) {
          outcome.fatSkippedByTimeout++;
          appendProbeLog(settings.outDir, {
            cand,
            outcomeKind: 'dead',
            outcomeReason: 'auto-timeout (skipped)',
          });
          continue;
        }

        const bl = entryHit(cand, mergedBlacklist, resolved);
        if (bl) {
          blacklisted.push({ cand, hit: bl });
          appendProbeLog(settings.outDir, {
            cand,
            outcomeKind: 'blacklisted',
            outcomeReason: `entry blacklist ${bl.address} (${bl.entry})`,
          });
          continue;
        }
        let tunnel = null;
        let exit = null;
        let latency = null;
        let mbps = null;
        let outcomeKind = 'dead';
        let outcomeReason = '';
        let openError = null;
        let startupStderr = '';
        let timedOut = false;   // NEW
        try {
          tunnel = await withTimeout(
            Tunnel.open(cand.node, xray, upstreamNode),
            settings.nodeTimeout,
            () => new Error(`open timeout`),
            (late) => { try { late && typeof late.close === 'function' && late.close(); } catch {} }
          );

          // NEW: latencyMedian теперь возвращает {ok, ms, timedOut}
          let lr = null;
          for (const url of latencyUrls) {
            lr = await tunnel.latencyMedian(url, 3, settings.latencyTimeout);
            if (lr.ok) break;
          }
          if (!lr || !lr.ok) {
            timedOut = lr?.timedOut ?? false;
            outcomeReason = timedOut ? 'no latency (timeout)' : 'no latency (all URLs failed)';
            dead.push({ cand, reason: outcomeReason, timedOut });
            continue;
          }
          latency = lr.ms;
          if (settings.maxLatencyMs > 0 && latency > settings.maxLatencyMs) {
            outcomeReason = `latency ${latency}ms > ${settings.maxLatencyMs}ms`;
            dead.push({ cand, reason: outcomeReason });
            continue;
          }

          exit = await withTimeout(tunnel.exitIp(), settings.exitTimeout, () => new Error('exit timeout'));
          if (!exit) {
            outcomeReason = 'no exit ip';
            dead.push({ cand, reason: outcomeReason });
            continue;
          }

          if (realIp && exit.ip === realIp) {
            outcomeReason = 'ip leak (exit == real)';
            dead.push({ cand, reason: outcomeReason });
            continue;
          }

          alive.push(cand);
          const exitBl = exitHit(exit.ip, mergedBlacklist);
          if (exitBl) {
            outcomeKind = 'blacklisted';
            outcomeReason = `exit blacklist ${exitBl.address} (${exitBl.entry})`;
            blacklisted.push({ cand, hit: exitBl });
            continue;
          }

          if (settings.speedEnabled) {
            mbps = await tunnel.speed(settings.speedUrls, settings.speedBytes, settings.speedTimeout);
            if (mbps == null) {
              outcomeReason = 'no speed';
              dead.push({ cand, reason: outcomeReason });
              continue;
            }
            if (mbps < outcome.thresholdMbps) {
              outcomeKind = 'tooSlow';
              outcomeReason = `${mbps.toFixed(1)} < ${outcome.thresholdMbps.toFixed(1)}`;
              tooSlow.push({ cand, mbps, floor: outcome.thresholdMbps });
              continue;
            }
          }

          const c = new Checked({
            node: cand.node, source: cand.source, exitIp: exit.ip, country: exit.country,
            latency, mbps, status: Status.published(),
          });
          publish.push(c);
          outcomeKind = 'published';
          outcomeReason = 'ok';
        } catch (e) {
          openError = e.message || String(e);
          outcomeReason = openError;
          dead.push({ cand, reason: openError });
          if (e.xrayStderr) startupStderr = e.xrayStderr;
        } finally {
          const stderr = startupStderr || (tunnel ? tunnel.getStderr() : '');
          appendProbeLog(settings.outDir, {
            cand, outcomeKind, outcomeReason, latency, exit, mbps, openError, stderr,
          });

          if (outcomeKind === 'dead') {
            // auto-blacklist — как раньше (для всех)
            if (settings.autoBlacklistEnabled && stderr) {
              const refusedIp = extractRefusedIp(stderr);
              if (refusedIp && appendAutoBlacklist(settings.outDir, refusedIp)) {
                outcome.autoBlacklistAdded++;
              }
              if (detectRealityCertError(stderr) && cand.node.security === 'reality') {
                const addr = cand.node.address;
                if (/^\d+\.\d+\.\d+\.\d+$/.test(addr)) {
                  if (appendAutoBlacklist(settings.outDir, addr)) {
                    outcome.autoBlacklistAdded++;
                  }
                } else {
                  const ips = resolved.get(addr) || [];
                  for (const ip of ips) {
                    if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
                      if (appendAutoBlacklist(settings.outDir, ip)) {
                        outcome.autoBlacklistAdded++;
                      }
                    }
                  }
                }
              }
            }
            // NEW: auto-timeout — ТОЛЬКО для fat + timedOut
            if (cand.isFat && timedOut && cand.node.address) {
              if (appendAutoTimeout(settings.outDir, cand.node.address)) {
                outcome.autoTimeoutAdded++;
              }
            }
          }

          if (tunnel) tunnel.close();
          await sleep(500 + Math.random() * 2000);
        }
      }
    }

    await Promise.all(Array.from({ length: concurrency }).map(() => worker()));

    for (const p of publish) {
      if (renamed.has(p.node)) continue;
      renamed.add(p.node);
      const code = p.country || 'UNKNOWN';
      const n = uniqueDigits(taken);
      const base = p.node.label || p.node.socketAddr();
      p.node.label = cleanLabel(base, p.country, String(n));
      p.node.extra.country = code;
      p.node.extra.exit = p.exitIp;
      if (p.latency != null) p.node.extra.ping = String(Math.round(p.latency));
      if (p.mbps != null) p.node.extra.mbps = p.mbps.toFixed(1);
    }
  }

  outcome.publishedTotal = publish.length;
  outcome.totalDeadCfg = dead.length;
  outcome.totalBlacklistedCfg = blacklisted.length;
  outcome.totalTooSlowCfg = tooSlow.length;

  await writeOutputs(settings, outcome, publish.map(p => p.node), stats, { dead, blacklisted, tooSlow });
  if (!settings.quiet) console.error(`  saved ${publish.length} published nodes to sub/ (default + variants)`);

  // ===== VERIFY PHASE =====
  let verifiedNodes = [];
  let verifyRan = false;

  if (settings.verifyEnabled && publish.length > 0) {
    const vlog = [`[${new Date().toISOString()}] VERIFY PHASE — ${publish.length} published node(s)`];
    let verifyNode = null;
    let verifySkipped = false;

    if (verifyCandidates.length === 0) {
      vlog.push(`  SKIP: VERIFY_PROXY not set or all candidates invalid`);
      outcome.verifySkippedReason = (settings.verifyProxies && settings.verifyProxies.length > 0) ? 'invalid VERIFY_PROXY' : 'no VERIFY_PROXY';
      verifySkipped = true;
      if (!settings.quiet) console.error('verify enabled but VERIFY_PROXY not set — skipping verify (main sub already written)');
    } else {
      const vpf = await preflightProxies({
        candidates: verifyCandidates, xray, settings, label: 'VERIFY PREFLIGHT',
        latencyUrlsBase: LATENCY_URL_FALLBACKS,
      });
      vlog.push(...vpf.logLines.map(l => '  ' + l));
      if (vpf.selected) {
        verifyNode = vpf.selected.node;
      } else {
        vlog.push(`  SKIP: all verify proxies failed → main sub unaffected, hard_checked not written`);
        outcome.verifySkippedReason = 'all verify proxies failed';
        verifySkipped = true;
        if (!settings.quiet) console.error('all verify proxies failed — skipping verify (main sub already written)');
      }
    }

    if (!verifySkipped && verifyNode) {
      verifyRan = true;
      const vPassed = [];
      const vFailed = [];
      let vi = 0;
      let verifyDone = 0;

      async function vworker() {
        while (true) {
          const i = vi++;
          if (i >= publish.length) return;
          const p = publish[i];
          verifyDone++;
          let tunnel = null;
          let ok = false;
          let reason = '';
          let lat = null;
          let exit = null;
          let vStderr = '';
          try {
            tunnel = await withTimeout(
              Tunnel.open(p.node, xray, verifyNode),
              settings.nodeTimeout,
              () => new Error('verify open timeout'),
              (late) => { try { late && typeof late.close === 'function' && late.close(); } catch {} }
            );

            let lr = null;
            for (const url of latencyUrls) {
              lr = await tunnel.latencyMedian(url, 3, settings.latencyTimeout);
              if (lr.ok) break;
            }
            if (!lr || !lr.ok) throw new Error('verify: no latency');
            lat = lr.ms;
            if (settings.maxLatencyMs > 0 && lat > settings.maxLatencyMs) {
              throw new Error(`verify: latency ${lat}ms > ${settings.maxLatencyMs}ms`);
            }

            exit = await withTimeout(tunnel.exitIp(), settings.exitTimeout, () => new Error('verify exit timeout'));
            if (!exit || !exit.ip) throw new Error('verify: no exit ip');

            ok = true;
            vPassed.push(p);
          } catch (e) {
            reason = e.message || String(e);
            vStderr = tunnel ? tunnel.getStderr() : '';
            vFailed.push({ p, reason });
          } finally {
            if (tunnel) tunnel.close();
          }

          appendProbeLog(settings.outDir, {
            cand: { node: p.node, source: p.source, isFat: p.node?.extra?.fat || false },
            outcomeKind: ok ? 'verified' : 'dead',
            outcomeReason: ok ? 'verify: ok' : `verify: ${reason}`,
            latency: lat, exit, mbps: null,
            openError: ok ? null : reason,
            stderr: vStderr,
          });

          if (!settings.quiet && (verifyDone % 10 === 0 || verifyDone === publish.length)) {
            console.error(`verify: ${verifyDone}/${publish.length} done (${vPassed.length} passed, ${vFailed.length} failed)`);
          }

          await sleep(500 + Math.random() * 2000);
        }
      }

      await Promise.all(Array.from({ length: Math.max(1, settings.concurrency) }).map(() => vworker()));

      vlog.push(`  verify result: ${vPassed.length} passed, ${vFailed.length} failed`);
      outcome.verifyAttempted = publish.length;
      outcome.verifyPassed = vPassed.length;
      outcome.verifyFailed = vFailed.length;
      verifiedNodes = vPassed;

      if (!settings.quiet) {
        console.error(`verify: ${vPassed.length} passed of ${outcome.verifyAttempted}, ${vFailed.length} failed (not in hard_checked)`);
      }
    }

    try {
      fs.mkdirSync(settings.outDir, { recursive: true });
      fs.appendFileSync(path.join(settings.outDir, 'probe.log'), vlog.join('\n') + '\n\n');
    } catch {}
  } else if (settings.verifyEnabled && publish.length === 0) {
    outcome.verifySkippedReason = 'no published nodes to verify';
  }

  if (verifiedNodes.length > 0) {
    await writeHardChecked(settings, outcome, verifiedNodes.map(p => p.node));
    if (!settings.quiet) console.error(`  saved ${verifiedNodes.length} verified nodes to sub/hard_checked`);
  } else if (verifyRan) {
    if (!settings.quiet) console.error(`  hard_checked: 0 nodes passed verify — file not written (old file untouched if any)`);
  }

  outcome.xrayNodes = publish.map(p => p.node);

  const creditedAlive = new Map();
  for (const c of alive) creditedAlive.set(c.source, (creditedAlive.get(c.source) || 0) + 1);
  const creditedPassed = new Map();
  for (const c of publish) creditedPassed.set(c.source, (creditedPassed.get(c.source) || 0) + 1);
  for (const st of stats) {
    st.alive = creditedAlive.get(st.name) || 0;
    st.passed = creditedPassed.get(st.name) || 0;
  }

  outcome.elapsedMs = Date.now() - started;

  try {
    const reasonCounts = new Map();
    for (const d of dead) reasonCounts.set(d.reason, (reasonCounts.get(d.reason) || 0) + 1);
    const protoCounts = new Map();
    for (const p of publish) {
      const pr = p.node.protocol;
      protoCounts.set(pr, (protoCounts.get(pr) || 0) + 1);
    }
    const upstreamStatus = outcome.upstreamFailed
      ? `FAILED (${outcome.upstreamError}) — direct fallback`
      : (upstreamNode ? `chained (${upstreamNode.protocol}://${upstreamNode.address}:${upstreamNode.port})` : 'disabled');
    const sourcesStatus = settings.sourcesInline ? 'SOURCES_LIST env' : settings.sources;
    const latencyOrder = latencyUrls.map(shortHost).join(' > ');
    const summary = [
      '=== SUMMARY ===',
      `elapsed: ${Date.now() - started}ms`,
      `sources from: ${sourcesStatus}`,
      `fat: ${outcome.fatSourceCount} source(s), ${outcome.fatCandidateCount} candidate(s), ${outcome.fatSkippedByTimeout} skipped by auto-timeout, +${outcome.autoTimeoutAdded} new to auto-timeout`,
      `normal: ${outcome.normalCandidateCount} candidate(s)`,
      `upstream: ${upstreamStatus}`,
      `latency order: ${latencyOrder}`,
      `total probed: ${probedDone}`,
      `published: ${publish.length} (sub/default)`,
      `dead: ${dead.length}`,
      `blacklisted: ${blacklisted.length}`,
      `tooSlow: ${tooSlow.length}`,
      settings.autoBlacklistEnabled
        ? `auto-blacklist: +${outcome.autoBlacklistAdded} new IP(s) this run`
        : `auto-blacklist: disabled`,
    ];

    if (!settings.verifyEnabled) {
      summary.push(`verify: disabled`);
    } else if (outcome.verifyAttempted > 0) {
      summary.push(`verify: ${outcome.verifyPassed}/${outcome.verifyAttempted} passed, ${outcome.verifyFailed} failed`);
      if (outcome.verifyPassed > 0) {
        summary.push(`hard_checked: ${outcome.verifyPassed} node(s) written to sub/hard_checked`);
      } else {
        summary.push(`hard_checked: not written (0 passed)`);
      }
    } else if (outcome.verifySkippedReason) {
      summary.push(`verify: skipped (${outcome.verifySkippedReason})`);
    }

    summary.push('', 'dead reasons:');
    for (const [r, c] of [...reasonCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 20)) {
      summary.push(`  ${c}× ${r}`);
    }
    if (protoCounts.size > 0) {
      summary.push('', 'published by protocol:');
      for (const [pr, c] of [...protoCounts.entries()].sort((a, b) => b[1] - a[1])) {
        summary.push(`  ${c}× ${pr}`);
      }
    }
    fs.appendFileSync(path.join(settings.outDir, 'probe.log'), '\n' + summary.join('\n') + '\n');
  } catch {}

  writeProgress(settings.outDir, {
    status: 'done', phase: 'done',
    sourcesTotal: allSources.length,
    sourcesDone: stats.filter(s => s.parsed > 0).length,
    totalParsedCfg: outcome.totalParsedCfg,
    candidates: candidates.length,
    chunksTotal: allChunks.length,
    chunkCurrent: allChunks.length,
    probed: probedDone, probedTotal: probedTotal,
    published: outcome.publishedTotal,
    dead: outcome.totalDeadCfg,
    blacklisted: outcome.totalBlacklistedCfg,
    tooSlow: outcome.totalTooSlowCfg,
    xrayVersion: outcome.xrayVersion,
    baselineMbps: outcome.baselineMbps,
    thresholdMbps: outcome.thresholdMbps,
    elapsedMs: outcome.elapsedMs,
    verifyAttempted: outcome.verifyAttempted,
    verifyPassed: outcome.verifyPassed,
    verifyFailed: outcome.verifyFailed,
    hardChecked: verifiedNodes.length,
    autoBlacklistEnabled: settings.autoBlacklistEnabled,
    fatEnabled: settings.fatEnabled,
    fatSourceCount: outcome.fatSourceCount,
    fatCandidateCount: outcome.fatCandidateCount,
    normalCandidateCount: outcome.normalCandidateCount,
    fatSkippedByTimeout: outcome.fatSkippedByTimeout,
    autoTimeoutAdded: outcome.autoTimeoutAdded,
    _force: true,
  });
  return {
    outcome, stats, files: collectFiles(settings),
    sourcesTotal: allSources.length,
    sourcesUsed: stats.filter(s => s.parsed > 0).length,
    duplicates, truncated,
  };
}

async function writeHardChecked(settings, outcome, nodes) {
  if (!nodes || nodes.length === 0) return;
  const outDir = settings.outDir;
  fs.mkdirSync(outDir, { recursive: true });

  let links = '';
  try { links = renderAll(nodes); }
  catch (e) { console.error(`ERROR: hard_checked renderAll: ${e.message}`); return; }

  const linkLines = links.split('\n').map(l => l.trim()).filter(l => l.includes('://'));
  if (linkLines.length === 0) {
    console.error(`ERROR: hard_checked: no valid links`);
    return;
  }

  writeText(path.join(outDir, 'hard_checked'), DEFAULT_HEADERS + linkLines.join('\n'));

  const sni = loadSni(settings.sniFile);
  try {
    const variants = await generateVariants(nodes, sni, 'hard_checked');
    let written = 0;
    for (const [name, content] of variants) {
      if (!content) continue;
      const lines = content.split('\n').map(l => l.trim()).filter(l => l.includes('://'));
      if (lines.length === 0) continue;
      writeText(path.join(outDir, name), DEFAULT_HEADERS + lines.join('\n'));
      written++;
    }
    if (!settings.quiet) {
      console.error(`  hard_checked variants: ${written} file(s)` + (sni ? ` (SNI: ${sni})` : ''));
    }
  } catch (e) {
    console.error(`WARNING: hard_checked variants failed: ${e.message}`);
  }
}

async function fetchSourceWithRetry(src, fetchOpts, settings) {
  let lastError = null;
  let lastNodes = [];
  let lastRawLinks = 0;
  let tookMs = 0;

  for (let attempt = 1; attempt <= MAX_SOURCE_ATTEMPTS; attempt++) {
    const t0 = Date.now();
    try {
      const sub = await fetchSubscription(src.url, fetchOpts);
      tookMs = Date.now() - t0;
      lastNodes = sub.nodes;
      lastRawLinks = sub.rawLinks;
      lastError = null;

      if (sub.nodes.length > 0) {
        return { entry: src, nodes: sub.nodes, rawLinks: sub.rawLinks, error: null, tookMs };
      }
      lastError = 'empty (0 nodes)';
    } catch (e) {
      tookMs = Date.now() - t0;
      lastError = e.message || String(e);
      lastNodes = [];
      lastRawLinks = 0;
    }

    if (attempt < MAX_SOURCE_ATTEMPTS) {
      if (!settings.quiet) {
        console.error(`  source ${src.name}: attempt ${attempt} failed (${lastError}), retry in ${RETRY_DELAY_MS / 1000}s...`);
      }
      await sleep(RETRY_DELAY_MS);
    }
  }

  return { entry: src, nodes: lastNodes, rawLinks: lastRawLinks, error: lastError, tookMs };
}

function uniqueDigits(taken) {
  while (true) {
    const n = 1000 + Math.floor(Math.random() * 9000);
    if (!taken.has(n)) { taken.add(n); return n; }
  }
}

const DEFAULT_HEADERS = [
  "#profile-title: @bober41🖤",
  "#profile-update-interval: 1",
  "#profile-web-page-url: https://boosty.to/ddani97/donate",
  "#support-url: https://t.me/c/2068969949/5",
  "#announce: По вопросам работы подписки обращайтесь в трепалку. При желании можете поддержать проект через сайт",
].join('\n') + '\n';

async function writeOutputs(settings, outcome, nodes, stats, extra) {
  const outDir = settings.outDir;
  fs.mkdirSync(outDir, { recursive: true });

  writeDeadAndReport(outDir, stats, extra);

  const sourcesOk = stats ? stats.filter(st => st.parsed > 0).length : 0;
  const sourcesTotal = stats ? stats.length : 0;
  if (sourcesOk === 0) {
    console.error(`CRITICAL: all ${sourcesTotal} source(s) failed. Not touching sub/default.`);
    return;
  }

  if (!nodes || nodes.length === 0) {
    console.error(`WARNING: sources OK (${sourcesOk}/${sourcesTotal}) but 0 live nodes. Keeping previous sub/default.`);
    return;
  }

  let links = '';
  try { links = renderAll(nodes); }
  catch (e) { console.error(`ERROR: renderAll failed: ${e.message}. Keeping previous sub/default.`); return; }

  const linkLines = links.split('\n').map(l => l.trim()).filter(l => l.includes('://'));
  if (linkLines.length === 0) {
    console.error(`ERROR: renderAll returned no valid links. Keeping previous sub/default.`);
    return;
  }
  links = linkLines.join('\n');

  if (!settings.quiet) {
    console.error(`  guard passed: ${sourcesOk}/${sourcesTotal} sources OK, ${linkLines.length} links written`);
  }

  writeText(path.join(outDir, 'default'), DEFAULT_HEADERS + links);

  const sni = loadSni(settings.sniFile);
  try {
    const variants = await generateVariants(nodes, sni);
    let written = 0;
    for (const [name, content] of variants) {
      if (!content) continue;
      const lines = content.split('\n').map(l => l.trim()).filter(l => l.includes('://'));
      if (lines.length === 0) continue;
      writeText(path.join(outDir, name), DEFAULT_HEADERS + lines.join('\n'));
      written++;
    }
    if (!settings.quiet) {
      console.error(`  variants: ${written} file(s) in ${outDir}/` + (sni ? ` (SNI: ${sni})` : ' (no sni.txt)'));
    }
  } catch (e) {
    console.error(`WARNING: variant generation failed (${e.message})`);
  }

  try {
    const meta = renderXrayConfig(nodes);
    if (!meta || meta.length < 10) throw new Error('empty meta');
    writeText(path.join(outDir, 'meta.json'), meta);
  } catch (e) {
    console.error(`WARNING: renderXrayConfig failed (${e.message}), meta.json not updated.`);
  }
}

function writeDeadAndReport(outDir, stats, extra) {
  const deadLines = [];
  for (const d of extra.dead || []) deadLines.push(`# ${d.reason}\n${safeLink(d.cand.node)}`);
  for (const d of extra.blacklisted || []) deadLines.push(`# blacklisted ${d.hit.address} (${d.hit.entry})\n${safeLink(d.cand.node)}`);
  for (const d of extra.tooSlow || []) deadLines.push(`# too slow ${d.mbps.toFixed(1)} < ${d.floor.toFixed(1)}\n${safeLink(d.cand.node)}`);
  writeText(path.join(outDir, 'dead.txt'), deadLines.join('\n'));

  const reportLines = [`# sources: ${stats.length}`];
  for (const s of stats) {
    const err = (s.error || '').replace(/https?:\/\/[^\s]+/g, '[url]');
    reportLines.push(`${s.name}\t${redactUrl(s.url)}\t${s.isFat ? 'FAT' : 'normal'}\tlimit=${s.limit || 0}\traw=${s.rawLinks}\tparsed=${s.parsed}\tunique=${s.unique}\tpassed=${s.passed}\terror=${err}`);
  }
  writeText(path.join(outDir, 'source_report.txt'), reportLines.join('\n'));
}

function safeLink(node) {
  try { return renderAll([node]); } catch { return ''; }
}

function collectFiles(settings) {
  return {
    default: path.join(settings.outDir, 'default'),
    meta: path.join(settings.outDir, 'meta.json'),
    dead: path.join(settings.outDir, 'dead.txt'),
    report: path.join(settings.outDir, 'source_report.txt'),
    probe: path.join(settings.outDir, 'probe.log'),
    autoBlacklist: path.join(settings.outDir, AUTO_BLACKLIST_FILE),
    autoTimeout: path.join(settings.outDir, AUTO_TIMEOUT_FILE),   // NEW
    hardChecked: path.join(settings.outDir, 'hard_checked'),
  };
}

function withTimeout(promise, ms, onTimeout, cleanup = null) {
  let timer;
  let timedOut = false;
  const t = new Promise((_, rej) => {
    timer = setTimeout(() => { timedOut = true; rej(onTimeout()); }, ms);
  });
  const raced = Promise.race([promise, t]).finally(() => clearTimeout(timer));
  if (cleanup) {
    promise.then(v => { if (timedOut) { try { cleanup(v); } catch {} } }).catch(() => {});
  }
  return raced;
}
