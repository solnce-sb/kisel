import path from 'node:path';
import fs from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { Outcome, Status, Checked } from './models.js';
import { loadSources, fetchTelegramChannel, loadTelegramChannels } from './sources.js';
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

// FIX: fallback URL для latency-теста. Если основной settings.latencyUrl
// заблокирован конкретным прокси — пробуем следующие.
const LATENCY_URL_FALLBACKS = [
  'https://www.gstatic.com/generate_204',
  'https://cp.cloudflare.com/generate_204',
  'https://captive.apple.com/hotspot-detect.html',
];

const PROGRESS_FILE = 'progress.json';
let _lastProgressWrite = 0;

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

export async function run(settings) {
  const outcome = new Outcome();
  outcome.startedAt = Date.now();
  const started = Date.now();

  if (settings.dryRun && settings.quiet === false) console.error('dry-run: no network calls will be made');

  writeProgress(settings.outDir, {
    status: 'running', phase: 'fetching',
    sourcesTotal: 0, sourcesDone: 0,
    probed: 0, probedTotal: 0,
    published: 0, dead: 0, blacklisted: 0, tooSlow: 0,
    _force: true,
  });

  let sources = [];
  try { sources = loadSources(settings.sources); }
  catch (e) { if (!settings.quiet) console.error(`sources: ${e.message}`); }
  if (settings.maxSources > 0) sources = sources.slice(0, settings.maxSources);
  writeProgress(settings.outDir, {
    status: 'running', phase: 'fetching',
    sourcesTotal: sources.length, sourcesDone: 0,
    probed: 0, probedTotal: 0,
    published: 0, dead: 0, blacklisted: 0, tooSlow: 0,
    _force: true,
  });
  if (sources.length === 0 && !settings.dryRun) {
    if (!settings.quiet) console.error('no sources configured — keeping previous sub/default untouched');
    return { outcome, stats: [], files: collectFiles(settings), sourcesTotal: 0, sourcesUsed: 0, duplicates: 0, truncated: 0 };
  }

  const fetchOpts = new FetchOptions();
  const fetchConcurrency = settings.fetchConcurrency || 8;
  const stats = [];
  const groups = [];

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

  const allSources = [...sources, ...tgResults.map(r => r.entry)];
  const sourceResults = [];
  let idx = 0;
  await Promise.all(Array.from({ length: fetchConcurrency }).map(async () => {
    while (true) {
      const i = idx++;
      if (i >= sources.length) return;
      sourceResults[i] = await fetchOne(sources[i]);
    }
  }));

  for (const r of tgResults) sourceResults.push(r);

  let totalCfg = 0, totalParsedCfg = 0;
  for (const r of sourceResults) {
    totalCfg += r.rawLinks;
    totalParsedCfg += r.nodes.length;
    const stat = { name: r.entry.name, url: r.entry.url, rawLinks: r.rawLinks, parsed: r.nodes.length, unique: 0, alive: 0, passed: 0, error: r.error, fetchMs: r.tookMs };
    stats.push(stat);
    const perSource = settings.perSource > 0 ? Math.min(r.nodes.length, settings.perSource) : r.nodes.length;
    groups.push(r.nodes.slice(0, perSource).map(n => ({ node: n, source: r.entry.name })));
  }
  outcome.totalCfg = totalCfg;
  outcome.totalParsedCfg = totalParsedCfg;

  const interleaved = [];
  const maxLen = groups.reduce((m, g) => Math.max(m, g.length), 0);
  for (let i = 0; i < maxLen; i++) for (const g of groups) if (i < g.length) interleaved.push(g[i]);

  const seen = new Set();
  let candidates = [];
  let duplicates = 0;
  for (const c of interleaved) {
    const k = c.node.strictKey();
    if (seen.has(k)) duplicates++;
    else { seen.add(k); candidates.push(c); }
  }
  let truncated = 0;
  outcome.totalMergedCfg = candidates.length;

  let chunks = [];
  if (settings.maxNodes != null && settings.maxNodes > 0) {
    for (let i = 0; i < candidates.length; i += settings.maxNodes) {
      chunks.push(candidates.slice(i, i + settings.maxNodes));
    }
  } else {
    chunks = [candidates];
  }

  if (settings.dryRun) {
    if (!settings.quiet) console.error(`dry-run: ${candidates.length} candidates after dedup (${duplicates} dropped, in ${chunks.length} chunks)`);
    writeProgress(settings.outDir, {
      status: 'done', phase: 'dry-run',
      sourcesTotal: allSources.length,
      sourcesDone: stats.filter(s => s.parsed > 0).length,
      totalParsedCfg: outcome.totalParsedCfg,
      candidates: candidates.length,
      chunksTotal: chunks.length,
      probed: 0, probedTotal: candidates.length,
      published: 0, dead: 0, blacklisted: 0, tooSlow: 0,
      _force: true,
    });
    return { outcome, stats, files: collectFiles(settings), sourcesTotal: allSources.length, sourcesUsed: stats.filter(s => s.parsed > 0).length, duplicates, truncated };
  }

  const blacklist = Blacklist.load(settings.blacklist);
  let resolved = new Map();
  if (!blacklist.isEmpty()) {
    resolved = await resolveAll(candidates.map(c => c.node.address), 32);
  }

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

  if (settings.speedEnabled) {
    const b = await baselineSpeed(settings.speedUrls, settings.speedBytes, settings.speedTimeout);
    outcome.baselineMbps = b;
    outcome.thresholdMbps = settings.effectiveThreshold(b);
    if (!settings.quiet && b != null) console.error(`baseline: ${b.toFixed(1)} Mbit/s, threshold ${outcome.thresholdMbps.toFixed(1)}`);
  }

  // FIX: real IP один раз — для детекта утечек (exit == real).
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
  const probedTotal = chunks.reduce((a, c) => a + c.length, 0);

  writeProgress(settings.outDir, {
    status: 'running', phase: 'probing',
    sourcesTotal: allSources.length,
    sourcesDone: stats.filter(s => s.parsed > 0).length,
    totalParsedCfg: outcome.totalParsedCfg,
    candidates: candidates.length,
    chunksTotal: chunks.length,
    chunkCurrent: 0,
    probed: 0, probedTotal: probedTotal,
    published: 0, dead: 0, blacklisted: 0, tooSlow: 0,
    xrayVersion: outcome.xrayVersion,
    baselineMbps: outcome.baselineMbps,
    thresholdMbps: outcome.thresholdMbps,
    _force: true,
  });

  for (let chunkIndex = 0; chunkIndex < chunks.length; chunkIndex++) {
    const chunk = chunks[chunkIndex];
    if (!settings.quiet && chunks.length > 1) {
      console.error(`\n--- chunk ${chunkIndex + 1}/${chunks.length} (${chunk.length} nodes) ---`);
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
          chunksTotal: chunks.length,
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
        const bl = entryHit(cand, blacklist, resolved);
        if (bl) {
          blacklisted.push({ cand, hit: bl });
          continue;
        }
        let tunnel = null;
        let exit = null;
        let latency = null;
        let mbps = null;
        try {
          tunnel = await withTimeout(
            Tunnel.open(cand.node, xray),
            settings.nodeTimeout,
            () => new Error(`open timeout`),
            (late) => { try { late && typeof late.close === 'function' && late.close(); } catch {} }
          );

          // FIX: multi-URL fallback + медиана из 3 замеров с fast-fail на первом.
          const urls = [...new Set([settings.latencyUrl, ...LATENCY_URL_FALLBACKS].filter(Boolean))];
          latency = null;
          for (const url of urls) {
            latency = await tunnel.latencyMedian(url, 3, settings.latencyTimeout);
            if (latency != null) break;
          }
          if (latency == null) { dead.push({ cand, reason: 'no latency (all URLs failed)' }); tunnel.close(); continue; }
          if (settings.maxLatencyMs > 0 && latency > settings.maxLatencyMs) {
            dead.push({ cand, reason: `latency ${latency}ms > ${settings.maxLatencyMs}ms` });
            tunnel.close(); continue;
          }

          exit = await withTimeout(tunnel.exitIp(), settings.exitTimeout, () => new Error('exit timeout'));
          if (!exit) { dead.push({ cand, reason: 'no exit ip' }); tunnel.close(); continue; }

          // FIX: IP-leak check — exit IP не должен совпадать с real IP.
          if (realIp && exit.ip === realIp) {
            dead.push({ cand, reason: 'ip leak (exit == real)' });
            tunnel.close(); continue;
          }

          alive.push(cand);
          const exitBl = exitHit(exit.ip, blacklist);
          if (exitBl) { blacklisted.push({ cand, hit: exitBl }); tunnel.close(); continue; }

          if (settings.speedEnabled) {
            mbps = await tunnel.speed(settings.speedUrls, settings.speedBytes, settings.speedTimeout);
            if (mbps == null) { dead.push({ cand, reason: 'no speed' }); tunnel.close(); continue; }
            if (mbps < outcome.thresholdMbps) { tooSlow.push({ cand, mbps, floor: outcome.thresholdMbps }); tunnel.close(); continue; }
          }

          const c = new Checked({
            node: cand.node, source: cand.source, exitIp: exit.ip, country: exit.country,
            latency, mbps, status: Status.published(),
          });
          publish.push(c);
        } catch (e) {
          dead.push({ cand, reason: e.message || String(e) });
        } finally {
          if (tunnel) tunnel.close();
          // FIX: джиттер между пробами (0.5–2.5 с) — снижает rate-limit на стороне прокси.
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

    outcome.publishedTotal = publish.length;
    outcome.totalDeadCfg = dead.length;
    outcome.totalBlacklistedCfg = blacklisted.length;
    outcome.totalTooSlowCfg = tooSlow.length;

    await writeOutputs(settings, outcome, publish.map(p => p.node), stats, { dead, blacklisted, tooSlow });
    if (!settings.quiet) console.error(`  saved ${publish.length} published nodes to sub/ (default + variants)`);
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

  writeProgress(settings.outDir, {
    status: 'done', phase: 'done',
    sourcesTotal: allSources.length,
    sourcesDone: stats.filter(s => s.parsed > 0).length,
    totalParsedCfg: outcome.totalParsedCfg,
    candidates: candidates.length,
    chunksTotal: chunks.length,
    chunkCurrent: chunks.length,
    probed: probedDone, probedTotal: probedTotal,
    published: outcome.publishedTotal,
    dead: outcome.totalDeadCfg,
    blacklisted: outcome.totalBlacklistedCfg,
    tooSlow: outcome.totalTooSlowCfg,
    xrayVersion: outcome.xrayVersion,
    baselineMbps: outcome.baselineMbps,
    thresholdMbps: outcome.thresholdMbps,
    elapsedMs: outcome.elapsedMs,
    _force: true,
  });
  return {
    outcome, stats, files: collectFiles(settings),
    sourcesTotal: allSources.length,
    sourcesUsed: stats.filter(s => s.parsed > 0).length,
    duplicates, truncated,
  };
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
  "#profile-title: Подписка-парсер от @bober41🖤",
  "#profile-update-interval: 1",
  "#profile-web-page-url: https://t.me/bober41",
  "#support-url: https://t.me/c/2068969949/5",
  "#announce-url: https://boosty.to/ddani97/donate",
  "#announce: base64: 0J/QviDQstC+0L/RgNC+0YHQsNC8INGB0LLRj9C30LDQvdC90YvQvCDRgSAg0L/QvtC00L/QuNGB0LrQvtC5INC+0LHRgNCw0YnQsNC50YLQtdGB0Ywg0LIg0YLRgNC10L/QsNC70LrRgyDRgSDRgtC10LPQvtC8IEBib2JlcjQxICwg0KPQstCw0LbQsNC10LzRi9C1INC/0L7Qu9GM0LfQvtCy0LDRgtC10LvQuCDQv9C+0LTQtNC10YDQttC40YLQtSDQv9C+0LbQsNC70YPQudGB0YLQsCDQv9C+0LTQv9C40YHQutGDINC00L7QvdCw0YLQvtC8INC90LAgYm9vc3R5LCDRjdGC0L4g0L/QvtC80L7QttC10YIg0LTQsNC70YzQvdC10LnRiNC10LzRgyDRgdGD0YnQtdGB0YLQstC+0LLQsNC90LjRjiDQtNCw0L3QvdC+0Lkg0L/QvtC00L/QuNGB0LrQuCDQuCDQv9GA0LjQtNCw0YHRgiDQvNC+0YLQuNCy0LDRhtC40Lgg0L3QtSDQt9Cw0LHRgNCw0YHRi9Cy0LDRgtGMINC10LUu",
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
    reportLines.push(`${s.name}\t${s.url}\traw=${s.rawLinks}\tparsed=${s.parsed}\tunique=${s.unique}\tpassed=${s.passed}\terror=${s.error || ''}`);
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
