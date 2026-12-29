import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import { spawn, execFile } from 'node:child_process';
import { inflateRawSync } from 'node:zlib';
import { promisify } from 'node:util';
import { SocksProxyAgent } from 'socks-proxy-agent';
import { NError } from './error.js';
import { probeConfig } from './xray.js';

const activeChildren = new Set();

export function killAllTunnels() {
  for (const child of activeChildren) {
    try { child.kill('SIGKILL'); } catch {}
  }
  activeChildren.clear();
}

const DEFAULT_VERSION = 'v26.11.9';
const EXIT_URL = 'http://ip-api.com/json/?fields=status,message,query,countryCode,country,city,isp,proxy,hosting';
const EXIT_FALLBACKS = ['https://api.ipify.org'];
const CF_TRACE_URL = 'https://1.1.1.1/cdn-cgi/trace';
const COUNTRY_IS_URL = 'https://api.country.is';
const LISTEN_TIMEOUT = 20_000;
const execFileAsync = promisify(execFile);

export function assetName() {
  const os_ = process.platform === 'android' ? 'linux' : process.platform;
  const arch = process.arch;
  const map = {
    'linux-x64': 'linux-64',
    'linux-ia32': 'linux-32',
    'linux-arm64': 'linux-arm64-v8a',
    'linux-arm': 'linux-arm32-v7a',
    'linux-ppc64': 'linux-ppc64',
    'linux-s390x': 'linux-s390x',
    'linux-riscv64': 'linux-riscv64',
    'darwin-x64': 'macos-64',
    'darwin-arm64': 'macos-arm64-v8a',
    'win32-x64': 'windows-64',
    'win32-ia32': 'windows-32',
    'win32-arm64': 'windows-arm64-v8a',
  };
  const tag = map[`${os_}-${arch}`];
  if (!tag) throw NError.fetch(`no Xray release for ${os_}/${arch}`);
  return `Xray-${tag}.zip`;
}

function binaryName() {
  return process.platform === 'win32' ? 'xray.exe' : 'xray';
}

function cacheDir(version) {
  const env = process.env.V2KEYLIB_XRAY_DIR;
  if (env && env.trim()) return path.join(env, version);
  const xdg = process.env.XDG_CACHE_HOME;
  if (xdg && xdg.trim()) return path.join(xdg, 'v2keylib', 'xray', version);
  const home = process.env.HOME || process.env.USERPROFILE;
  if (!home) throw NError.fetch('no HOME for Xray cache');
  return path.join(home, '.cache', 'v2keylib', 'xray', version);
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function unzipBinary(buf) {
  const sig = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
  let off = 0;
  while (off < buf.length - 4) {
    const idx = buf.indexOf(sig, off);
    if (idx < 0) break;
    try {
      const method = buf.readUInt16LE(idx + 8);
      const compSize = buf.readUInt32LE(idx + 18);
      const nameLen = buf.readUInt16LE(idx + 26);
      const extraLen = buf.readUInt16LE(idx + 28);
      const nameStart = idx + 30;
      const name = buf.slice(nameStart, nameStart + nameLen).toString('utf8');
      const base = name.split('/').pop();
      const dataStart = nameStart + nameLen + extraLen;
      const data = buf.slice(dataStart, dataStart + compSize);
      if (base === binaryName()) {
        if (method === 0) return data;
        if (method === 8) return inflateRawSync(data);
        throw NError.fetch(`zip method ${method} not supported for ${base}`);
      }
      off = dataStart + compSize;
    } catch (e) {
      off = idx + 4;
    }
  }
  throw NError.fetch(`no ${binaryName()} inside the archive`);
}

export class Xray {
  constructor(binaryPath, version) {
    this.path = binaryPath;
    this.version = version;
  }

  static system() {
    const env = process.env.PATH || '';
    const sep = process.platform === 'win32' ? ';' : ':';
    for (const dir of env.split(sep)) {
      const candidate = path.join(dir, binaryName());
      try { if (fs.statSync(candidate).isFile()) return new Xray(candidate, 'system'); }
      catch {}
    }
    return null;
  }

  static fromPath(p) { return new Xray(p, 'custom'); }

  static async fetch(version = DEFAULT_VERSION) {
    const dir = cacheDir(version);
    const target = path.join(dir, binaryName());
    if (fs.existsSync(target)) return new Xray(target, version);
    fs.mkdirSync(dir, { recursive: true });

    const asset = assetName();
    const url = `https://github.com/XTLS/Xray-core/releases/download/${version}/${asset}`;
    console.error(`downloading ${url}`);
    const resp = await fetch(url);
    if (!resp.ok) throw NError.fetch(`${url}: ${resp.status}`);
    const buf = Buffer.from(await resp.arrayBuffer());
    const got = sha256(buf);

    try {
      const dgstResp = await fetch(url + '.dgst');
      if (dgstResp.ok) {
        const text = await dgstResp.text();
        const expected = text.split('\n').map(l => l.split('=')).find(([k]) => k && k.trim().toLowerCase() === 'sha2-256')?.[1]?.trim();
        if (expected && expected.toLowerCase() !== got) {
          throw NError.fetch(`${asset}: sha256 mismatch (${got} != ${expected})`);
        }
      }
    } catch (e) {
      if (e instanceof NError) throw e;
      console.error(`${asset}: no published digest, skipping check`);
    }

    const binary = unzipBinary(buf);
    const tmp = target + '.partial';
    fs.writeFileSync(tmp, binary);
    try { fs.chmodSync(tmp, 0o755); } catch {}
    fs.renameSync(tmp, target);
    return new Xray(target, version);
  }

  async check() {
    const out = await new Promise((resolve, reject) => {
      const p = spawn(this.path, ['version'], { stdio: ['ignore', 'pipe', 'pipe'] });
      let acc = '';
      p.stdout.on('data', d => acc += d.toString());
      p.on('error', reject);
      p.on('close', code => resolve({ code, acc }));
    });
    if (out.code !== 0) throw NError.fetch(`${this.path}: exit ${out.code}`);
    return out.acc.split('\n')[0].trim();
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

function privateDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'v2keylib-probe-'));
  try { fs.chmodSync(dir, 0o700); } catch {}
  return dir;
}

export class Tunnel {
  constructor(child, socks, dir, stderrBuf) {
    this.child = child;
    this.socks = socks;
    this.dir = dir;
    this.stderrBuf = stderrBuf;
    this._closed = false;
  }

  getStderr() {
    return this.stderrBuf ? this.stderrBuf.data : '';
  }

  static async open(node, xray, upstreamNode = null) {
    const socksPort = await freePort();
    const config = probeConfig(node, socksPort, upstreamNode);
    const dir = privateDir();
    const configPath = path.join(dir, 'config.json');
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2));

    const stderrBuf = { data: '' };
    const MAX = 65536;

    const child = spawn(xray.path, ['run', '-c', configPath], {
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: false,
    });

    const grab = (d) => {
      if (stderrBuf.data.length < MAX) stderrBuf.data += d.toString();
    };
    child.stdout.on('data', grab);
    child.stderr.on('data', grab);

    activeChildren.add(child);
    child.on('exit', () => activeChildren.delete(child));

    const socksAddr = `127.0.0.1:${socksPort}`;
    try {
      await waitForListener(child, socksPort);
    } catch (e) {
      e.xrayStderr = stderrBuf.data;
      e.xrayExitCode = child.exitCode;
      try { child.kill('SIGKILL'); } catch {}
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      throw e;
    }
    return new Tunnel(child, socksAddr, dir, stderrBuf);
  }

  async exitIp(timeoutMs = 10_000) {
    return await exitIpViaSocks(this.socks, timeoutMs);
  }

  // NEW: raw latency — возвращает {ok, ms, timedOut, error?}
  async latencyRaw(url, bytes = 1_000_000, timeoutMs = 8_000) {
    const secs = Math.max(2, Math.floor(timeoutMs / 1000));
    const started = Date.now();
    try {
      await execFileAsync('curl', [
        '-sS', '-o', '/dev/null', '--max-time', String(secs),
        '-H', `Range: bytes=0-${Math.max(0, bytes - 1)}`,
        '--socks5-hostname', this.socks,
        '-A', 'v2keylib/0.1',
        url,
      ], { timeout: (secs + 2) * 1000 });
      return { ok: true, ms: Date.now() - started, timedOut: false };
    } catch (e) {
      const elapsed = Date.now() - started;
      // curl exit 28 = timeout; node execFile timeout — elapsed ~ close to secs
      const isTimeout = (e.code === 28) || (elapsed >= secs * 1000 - 500);
      return { ok: false, ms: elapsed, timedOut: isTimeout, error: e.message || String(e) };
    }
  }

  async latency(url, bytes = 1_000_000, timeoutMs = 8_000) {
    const r = await this.latencyRaw(url, bytes, timeoutMs);
    return r.ok ? r.ms : null;
  }

  // NEW: возврат {ok, ms?, timedOut}. Fast-fail на первом провале.
  async latencyMedian(url, tries = 3, timeoutMs = 8_000) {
    const quick = Math.min(timeoutMs, 5000);
    const times = [];
    let anyTimedOut = false;
    for (let i = 0; i < tries; i++) {
      const r = await this.latencyRaw(url, 1_000_000, i === 0 ? quick : timeoutMs);
      if (r.ok) times.push(r.ms);
      else {
        if (r.timedOut) anyTimedOut = true;
        if (i === 0) return { ok: false, timedOut: anyTimedOut };
      }
      if (i < tries - 1) await new Promise(r => setTimeout(r, 200));
    }
    if (times.length < 2) return { ok: false, timedOut: anyTimedOut };
    times.sort((a, b) => a - b);
    return { ok: true, ms: times[Math.floor(times.length / 2)], timedOut: false };
  }

  async speed(urls, targetBytes = 8_000_000, timeoutMs = 20_000) {
    for (const url of urls) {
      const mbps = await this._speedOnce(url, targetBytes, timeoutMs);
      if (mbps != null) return mbps;
    }
    return null;
  }

  async _speedOnce(url, target, timeoutMs) {
    const secs = Math.max(3, Math.floor(timeoutMs / 1000));
    try {
      const { stdout } = await execFileAsync('curl', [
        '-sS', '-o', '/dev/null', '--max-time', String(secs),
        '-H', `Range: bytes=0-${Math.max(0, target - 1)}`,
        '--socks5-hostname', this.socks,
        '-A', 'v2keylib/0.1',
        '-w', '%{speed_download}',
        url,
      ], { timeout: (secs + 2) * 1000, maxBuffer: 1024 });
      const bps = parseFloat(stdout.trim());
      if (!Number.isFinite(bps) || bps <= 0) return null;
      const mbps = bps * 8 / 1e6;
      if (mbps <= 0) return null;
      return mbps;
    } catch (e) { return null; }
  }

  close() {
    if (this._closed) return;
    this._closed = true;
    try { this.child.kill('SIGKILL'); } catch {}
    try { fs.rmSync(this.dir, { recursive: true, force: true }); } catch {}
    activeChildren.delete(this.child);
  }
}

async function waitForListener(child, port) {
  const deadline = Date.now() + LISTEN_TIMEOUT;
  while (Date.now() < deadline) {
    if (child.exitCode != null) throw NError.probe(`xray exited with ${child.exitCode}`);
    const ok = await new Promise(resolve => {
      const s = net.createConnection({ host: '127.0.0.1', port }, () => { s.destroy(); resolve(true); });
      s.once('error', () => resolve(false));
      s.setTimeout(500, () => { s.destroy(); resolve(false); });
    });
    if (ok) return;
    await new Promise(r => setTimeout(r, 100));
  }
  throw NError.probe(`xray never listened on 127.0.0.1:${port}`);
}

function socksAgent(socksAddr) {
  return new SocksProxyAgent('socks5h://' + socksAddr);
}

function httpGet(url, opts) {
  opts = opts || {};
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: opts.method || 'GET',
      headers: opts.headers || {},
      agent: opts.agent,
    }, resolve);
    req.on('error', reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

function readBody(res, maxBytes) {
  return new Promise(resolve => {
    const chunks = [];
    let got = 0;
    res.on('data', d => { chunks.push(d); got += d.length; if (maxBytes && got >= maxBytes) res.destroy(); });
    res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    res.on('error', () => resolve(Buffer.concat(chunks).toString('utf8')));
    res.on('close', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

function raceTimeout(promise, ms, onTimeout) {
  let timer;
  const t = new Promise((_, rej) => {
    timer = setTimeout(() => rej(onTimeout ? onTimeout() : new Error('timeout')), ms);
  });
  return Promise.race([promise, t]).finally(() => clearTimeout(timer));
}

function parseCloudflareTrace(text) {
  const fields = {};
  for (const rawLine of String(text).split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    fields[line.slice(0, eq)] = line.slice(eq + 1);
  }
  if (!fields.ip) return null;
  const loc = (fields.loc || '').toUpperCase();
  const country = /^[A-Z]{2}$/.test(loc) && loc !== 'XX' && loc !== 'T1' ? loc : null;
  return { ip: fields.ip, country };
}

export async function exitIpViaSocks(socksAddr, timeoutMs = 10_000) {
  const curlSocks = async (url, timeoutSec) => {
    try {
      const { stdout } = await execFileAsync('curl', [
        '-sS', '--max-time', String(timeoutSec),
        '--socks5-hostname', socksAddr,
        '-A', 'v2keylib/0.1',
        url,
      ], { timeout: (timeoutSec + 2) * 1000, maxBuffer: 64 * 1024 });
      return stdout;
    } catch (e) {
      return '';
    }
  };

  const secs = Math.max(3, Math.min(5, Math.floor(timeoutMs / 1000)));
  let ip = null;
  let country = null;

  const traceText = await curlSocks(CF_TRACE_URL, secs);
  if (traceText) {
    const parsed = parseCloudflareTrace(traceText);
    if (parsed) {
      ip = parsed.ip;
      country = parsed.country;
    }
  }

  if (!country) {
    const apiText = await curlSocks(EXIT_URL, secs);
    if (apiText) {
      try {
        const v = JSON.parse(apiText);
        if (v.status === 'success' && v.query) {
          if (!ip) ip = v.query;
          if (v.countryCode) country = v.countryCode;
        }
      } catch (e) { /* ignore */ }
    }
  }

  if (!country && ip) {
    const cText = await curlSocks(`${COUNTRY_IS_URL}/${ip}`, secs);
    if (cText) {
      try {
        const v = JSON.parse(cText);
        if (v.country && /^[A-Z]{2}$/.test(v.country)) country = v.country;
      } catch (e) { /* ignore */ }
    }
  }

  if (!ip) {
    for (const fb of EXIT_FALLBACKS) {
      const body = (await curlSocks(fb, secs)).trim();
      if (/^\d+\.\d+\.\d+\.\d+$/.test(body) || /^[0-9a-f:]+$/i.test(body)) {
        ip = body;
        break;
      }
    }
  }

  if (!ip) return null;
  return { ip, country, city: null, isp: null, hosting: false };
}

export async function baselineSpeed(urls, bytes, timeoutMs) {
  for (const url of urls) {
    try {
      const started = Date.now();
      const res = await raceTimeout(httpGet(url, {
        headers: { Range: 'bytes=0-' + (bytes - 1) },
      }), timeoutMs);
      if (res.statusCode < 200 || res.statusCode >= 300) { res.destroy(); continue; }
      const mbps = await new Promise(resolve => {
        let got = 0, firstByteAt = null;
        const deadline = started + timeoutMs;
        const timer = setTimeout(() => { res.destroy(); resolve(null); }, timeoutMs);
        res.on('data', d => {
          if (firstByteAt == null) firstByteAt = Date.now();
          got += d.length;
          if (got >= bytes || Date.now() >= deadline) {
            clearTimeout(timer); res.destroy();
            if (firstByteAt && got) { const s = (Date.now() - firstByteAt) / 1000; resolve(s > 0 ? got * 8 / s / 1e6 : null); }
            else resolve(null);
          }
        });
        res.on('end', () => {
          clearTimeout(timer);
          if (firstByteAt && got) { const s = (Date.now() - firstByteAt) / 1000; resolve(s > 0 ? got * 8 / s / 1e6 : null); }
          else resolve(null);
        });
        res.on('error', () => { clearTimeout(timer); resolve(null); });
      });
      if (mbps != null) return mbps;
    } catch (e) { continue; }
  }
  return null;
}
