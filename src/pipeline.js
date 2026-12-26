// src/pipeline.js
import path from 'node:path';
import fs from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { Outcome, Status, Checked } from './models.js';
import { loadSources, fetchTelegramChannel, loadTelegramChannels } from './sources.js';
import { fetchSubscription, FetchOptions } from './subscription.js';
import { parseBody, parseLink, Protocol, renderAll } from './v2keylib.js';
import { dedup, dedupByEndpoint, cleanStubs, dropIps, keepPorts, keepProtocols } from './filter.js';
import { Blacklist, entryHit, exitHit, resolveAll } from './blacklist.js';
import { Xray, Tunnel, baselineSpeed, exitIpViaSocks } from './tunnel.js';
import { renderXrayConfig } from './xray.js';
import { writeText, readText, fileExists } from './util.js';
import { cleanLabel } from './naming.js';
import { loadSni, generateVariants } from './outputs.js';
import { VLESS_CONFIG } from './x.js';

const MAX_SOURCE_ATTEMPTS = 3;
const RETRY_DELAY_MS = 40_000;

// Fallback URL'ы для latency-теста, если основной settings.latencyUrl не отвечает через конкретный прокси
const LATENCY_URL_FALLBACKS = [
  'https://www.gstatic.com/generate_204',
  'https://cp.cloudflare.com/generate_204',
  'https://captive.apple.com/hotspot-detect.html',
];

// Сервисы, хотя бы один из которых должен быть доступен через VLESS-прокси
const VLESS_TARGETS = ['https://vk.ru', 'https://ya.ru', 'https://max.ru'];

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

async function withTimeout(promise, ms, errFactory, onLate) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(errFactory()), ms);
      }),
    ]);
  } catch (e) {
    if (onLate) onLate(promise.catch(() => {}));
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Проверяет VLESS-конфиг как промежуточный прокси.
 * Возвращает { works, node }.
 * Если конфиг пуст / не vless:// — сразу false.
 * Если ни один из VLESS_TARGETS не отвечает через туннель — false.
 */
async function checkVlessProxy(xray) {
  if (!VLESS_CONFIG || !VLESS_CONFIG.startsWith('vless://')) {
    return { works: false, node: null };
  }
  let tunnel = null;
  try {
    const node = parseLink(VLESS_CONFIG);
    if (!node) return { works: false, node: null };

    tunnel = await Tunnel.open(node, xray);

    for (const url of VLESS_TARGETS) {
      // VERIFY: сигнатура latencyMedian(url, tries, timeoutMs). tries=3 — иначе
      // внутренняя проверка `times.length < 2` всегда вернёт null.
      const latency = await tunnel.latencyMedian(url, 3, 8_000);
      if (latency != null) {
        return { works: true, node };
      }
    }
    return { works: false, node: null };
  } catch (e) {
    if (console.error) console.error(`vless proxy check failed: ${e.message}`);
    return { works: false, node: null };
  } finally {
    if (tunnel) tunnel.close();
  }
}

function collectFiles(settings) {
  const base = path.join(settings.outDir, 'sub');
  return {
    dir: base,
    default: path.join(base, 'default.txt'),
    full: path.join(base, 'full.txt'),
  };
}

export async function run(settings) {
  const outcome = new Outcome();
  outcome.startedAt = Date.now();
  const started = Date.now();

  if (settings.dryRun && settings.quiet === false) console.error('dry-run: no network calls will be made');

  writeProgress(settings.outDir, {
    status: 'running', phase: 'fetching', sourcesTotal: 0, sourcesDone: 0,
    probed: 0, probedTotal: 0, published: 0, dead: 0, blacklisted: 0, tooSlow: 0, _force: true,
  });

  // ---------- FETCH SOURCES ----------
  let baseSources = [];
  try { baseSources = loadSources(settings.sources); } catch (e) { if (!settings.quiet) console.error(`sources: ${e.message}`); }
  if (settings.maxSources > 0) baseSources = baseSources.slice(0, settings.maxSources);

  const allSources = [...baseSources];
  if (settings.telegramChannels && settings.telegramChannels.length) {
    try {
      const tg = await loadTelegramChannels(settings.telegramChannels);
      allSources.push(...tg);
    } catch (e) {
      if (!settings.quiet) console.error(`telegram: ${e.message}`);
    }
  }

  writeProgress(settings.outDir, {
    status: 'running', phase: 'fetching', sourcesTotal: allSources.length, sourcesDone: 0,
    probed: 0, probedTotal: 0, published: 0, dead: 0, blacklisted: 0, tooSlow: 0, _force: true,
  });

  if (allSources.length === 0 && !settings.dryRun) {
    if (!settings.quiet) console.error('no sources configured — keeping previous sub/default untouched');
    return { outcome, stats: [], files: collectFiles(settings), sourcesTotal: 0, sourcesUsed: 0, duplicates: 0, truncated: 0 };
  }

  // ---------- FETCH + PARSE ----------
  const fetchOpts = new FetchOptions();
  const fetchConcurrency = settings.fetchConcurrency || 8;
  const stats = [];
  const candidates = [];
  let duplicates = 0;
  let fetchDone = 0;

  async function fetchSource(src) {
    let lastErr = null;
    for (let attempt = 1; attempt <= MAX_SOURCE_ATTEMPTS; attempt++) {
      try {
        // VERIFY: сигнатура fetchSubscription(src, FetchOptions) — возможно, порядок иной
        const body = await fetchSubscription(src, fetchOpts);
        return { body, error: null };
      } catch (e) {
        lastErr = e.message || String(e);
        if (attempt < MAX_SOURCE_ATTEMPTS) await sleep(RETRY_DELAY_MS);
      }
    }
    return { body: null, error: lastErr || 'max attempts reached' };
  }

  async function fetchWorker() {
    while (true) {
      const i = fetchDone++;
      if (i >= allSources.length) return;
      const src = allSources[i];
      const { body, error } = await fetchSource(src);
      if (body) {
        // VERIFY: parseBody(body) → массив Node. Если возвращает {nodes, count} — адаптируйте.
        const parsed = parseBody(body) || [];
        stats.push({ source: String(src), parsed: parsed.length });
        for (const n of parsed) candidates.push({ node: n, source: String(src) });
      } else {
        stats.push({ source: String(src), parsed: 0, error });
        if (!settings.quiet && error) console.error(`source failed: ${src}: ${error}`);
      }
      writeProgress(settings.outDir, {
        status: 'running', phase: 'fetching',
        sourcesTotal: allSources.length,
        sourcesDone: stats.filter(s => s.parsed > 0).length,
      });
    }
  }
  await Promise.all(Array.from({ length: fetchConcurrency }).map(() => fetchWorker()));

  outcome.totalParsedCfg = candidates.length;
  const before = candidates.length;

  // ---------- DEDUP + FILTER ----------
  let deduped = dedup(candidates);
  deduped = dedupByEndpoint(deduped);
  deduped = cleanStubs(deduped);
  if (settings.keepPorts && settings.keepPorts.length) deduped = keepPorts(deduped, settings.keepPorts);
  if (settings.keepProtocols && settings.keepProtocols.length) deduped = keepProtocols(deduped, settings.keepProtocols);
  if (settings.dropIps) deduped = dropIps(deduped);
  duplicates = before - deduped.length;

  // ---------- BLACKLIST ----------
  const blacklist = new Blacklist();
  try { await blacklist.load(); } catch (e) { if (!settings.quiet) console.error(`blacklist load: ${e.message}`); }
  const resolved = new Map();
  try { await resolveAll(blacklist, resolved); } catch (e) { if (!settings.quiet) console.error(`blacklist resolve: ${e.message}`); }

  // ---------- CHUNKING ----------
  const chunkSize = settings.chunkSize || 2000;
  const chunks = [];
  for (let i = 0; i < deduped.length; i += chunkSize) chunks.push(deduped.slice(i, i + chunkSize));

  // ---------- XRAY ----------
  let xray = Xray.system();
  if (!xray) {
    try {
      xray = await Xray.fetch();
    } catch (e) {
      if (!settings.quiet) console.error(`cannot get Xray: ${e.message} — keeping previous sub/default untouched`);
      return { outcome, stats, files: collectFiles(settings), sourcesTotal: allSources.length, sourcesUsed: stats.filter(s => s.parsed > 0).length, duplicates, truncated: 0 };
    }
  }
  try {
    outcome.xrayVersion = await xray.check();
    if (!settings.quiet) console.error(`xray: ${outcome.xrayVersion}`);
  } catch (e) {
    if (!settings.quiet) console.error(`xray check failed: ${e.message}`);
  }

  // ---------- VLESS PROXY CHECK ----------
  const vlessResult = await checkVlessProxy(xray);
  if (vlessResult.works) {
    settings.useVlessProxy = true;
    settings.vlessProxyNode = vlessResult.node;
    if (!settings.quiet) console.error('✅ VLESS proxy active — subsequent checks will go through it');
  } else {
    settings.useVlessProxy = false;
    settings.vlessProxyNode = null;
    if (!settings.quiet) console.error('❌ VLESS proxy unavailable — checking directly');
  }

  // ---------- SPEED BASELINE ----------
  if (settings.speedEnabled) {
    // VERIFY: сигнатура baselineSpeed(urls, bytes, timeout)
    const b = await baselineSpeed(settings.speedUrls, settings.speedBytes, settings.speedTimeout);
    outcome.baselineMbps = b;
    // VERIFY: settings.effectiveThreshold(b) — функция на settings
    outcome.thresholdMbps = settings.effectiveThreshold(b);
    if (!settings.quiet && b != null) console.error(`baseline: ${b.toFixed(1)} Mbit/s, threshold ${outcome.thresholdMbps.toFixed(1)}`);
  }

  // ---------- REAL IP ----------
  let realIp = null;
  try {
    const r = await fetch('http://ip-api.com/json/?fields=query', { signal: AbortSignal.timeout(5000) });
    const j = await r.json();
    realIp = j.query || null;
    if (!settings.quiet && realIp) console.error(`real IP: ${realIp}`);
  } catch (e) {
    if (!settings.quiet) console.error(`cannot detect real IP: ${e.message}`);
  }

  // ---------- PROBING ----------
  const publish = [];
  const dead = [];
  const blacklisted = [];
  const tooSlow = [];
  const alive = [];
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
    probed: 0, probedTotal, published: 0, dead: 0, blacklisted: 0, tooSlow: 0,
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
          probed: probedDone, probedTotal,
          published: publish.length, dead: dead.length,
          blacklisted: blacklisted.length, tooSlow: tooSlow.length,
          xrayVersion: outcome.xrayVersion,
          baselineMbps: outcome.baselineMbps,
          thresholdMbps: outcome.thresholdMbps,
        });

        if (!settings.quiet && (probedDone % 10 === 0 || probedDone === probedTotal)) {
          console.error(`progress: ${probedDone}/${probedTotal} started; published ${publish.length}, dead ${dead.length}, blacklisted ${blacklisted.length}, tooSlow ${tooSlow.length}`);
        }

        const bl = entryHit(cand, blacklist, resolved);
        if (bl) { blacklisted.push({ cand, hit: bl }); continue; }

        let tunnel = null;
        let exit = null;
        let latency = null;
        let mbps = null;

        try {
          // Цепочка: если VLESS-прокси активен — Tunnel.open использует его как upstream
          tunnel = await withTimeout(
            Tunnel.open(cand.node, xray, settings.useVlessProxy ? settings.vlessProxyNode : null),
            settings.nodeTimeout,
            () => new Error('open timeout'),
            (late) => { try { late && typeof late.close === 'function' && late.close(); } catch {} }
          );

          const urls = [...new Set([settings.latencyUrl, ...LATENCY_URL_FALLBACKS].filter(Boolean))];
          latency = null;
          for (const url of urls) {
            latency = await tunnel.latencyMedian(url, 3, settings.latencyTimeout);
            if (latency != null) break;
          }
          if (latency == null) { dead.push({ cand, reason: 'no latency (all URLs failed)' }); continue; }
          if (settings.maxLatencyMs > 0 && latency > settings.maxLatencyMs) {
            dead.push({ cand, reason: `latency ${latency}ms > ${settings.maxLatencyMs}ms` });
            continue;
          }

          exit = await withTimeout(tunnel.exitIp(), settings.exitTimeout, () => new Error('exit timeout'));
          if (!exit) { dead.push({ cand, reason: 'no exit ip' }); continue; }
          if (realIp && exit.ip === realIp) { dead.push({ cand, reason: 'ip leak (exit == real)' }); continue; }

          alive.push(cand);

          const exitBl = exitHit(exit.ip, blacklist);
          if (exitBl) { blacklisted.push({ cand, hit: exitBl }); continue; }

          if (settings.speedEnabled) {
            mbps = await tunnel.speed(settings.speedUrls, settings.speedBytes, settings.speedTimeout);
            if (mbps == null) { dead.push({ cand, reason: 'no speed' }); continue; }
            if (mbps < outcome.thresholdMbps) {
              tooSlow.push({ cand, mbps, floor: outcome.thresholdMbps });
              continue;
            }
          }

          const c = new Checked({
            node: cand.node,
            source: cand.source,
            exitIp: exit.ip,
            country: exit.country,
            latency,
            mbps,
            status: Status.published(),
          });
          publish.push(c);
        } catch (e) {
          dead.push({ cand, reason: e.message || String(e) });
        } finally {
          if (tunnel) tunnel.close();
          await sleep(500 + Math.random() * 2000);
        }
      }
    }
    await Promise.all(Array.from({ length: concurrency }).map(() => worker()));
  }

  // ---------- RENDER + WRITE ----------
  const files = collectFiles(settings);

  let sniList = [];
  try { sniList = loadSni(settings.sniFile); } catch {}
  // VERIFY: сигнатура generateVariants(publish, sniList) и renderAll(publish, options).
  // В оригинале может быть больше вариантов (например, для разных клиентов).
  const variants = generateVariants(publish, sniList);

  try {
    if (!settings.dryRun) {
      fs.mkdirSync(files.dir, { recursive: true });
      // VERIFY: renderAll может принимать опции по-разному — сверьте с вашим v2keylib.js
      writeText(files.default, renderAll(publish, { protocol: settings.defaultProtocol }));
      writeText(files.full, renderAll(publish, { variant: 'full' }));
    }
  } catch (e) {
    if (!settings.quiet) console.error(`render failed: ${e.message}`);
  }

  // ---------- FINAL OUTCOME ----------
  outcome.finishedAt = Date.now();
  outcome.durationMs = outcome.finishedAt - started;
  outcome.published = publish.length;
  outcome.dead = dead.length;
  outcome.blacklisted = blacklisted.length;
  outcome.tooSlow = tooSlow.length;

  writeProgress(settings.outDir, {
    status: 'done', phase: 'finished',
    sourcesTotal: allSources.length,
    sourcesDone: stats.filter(s => s.parsed > 0).length,
    totalParsedCfg: outcome.totalParsedCfg,
    candidates: candidates.length,
    chunksTotal: chunks.length,
    chunkCurrent: chunks.length,
    probed: probedDone, probedTotal,
    published: publish.length, dead: dead.length,
    blacklisted: blacklisted.length, tooSlow: tooSlow.length,
    xrayVersion: outcome.xrayVersion,
    baselineMbps: outcome.baselineMbps,
    thresholdMbps: outcome.thresholdMbps,
    durationMs: outcome.durationMs,
    _force: true,
  });

  return {
    outcome,
    stats,
    files,
    sourcesTotal: allSources.length,
    sourcesUsed: stats.filter(s => s.parsed > 0).length,
    duplicates,
    truncated: 0,
  };
}
