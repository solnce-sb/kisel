// src/tunnel.js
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
import { probeConfig, outboundBody } from './xray.js';

const activeChildren = new Set();
export function killAllTunnels() {
  for (const child of activeChildren) { try { child.kill('SIGKILL'); } catch {} }
  activeChildren.clear();
}

const DEFAULT_VERSION = 'v26.11.9';
const EXIT_URL = 'http://ip-api.com/json/?fields=status,message,query,countryCode,country,city,isp,proxy,hosting';
const EXIT_FALLBACKS = ['https://api.ipify.org', 'https://icanhazip.com', 'https://ifconfig.me/ip'];
const CF_TRACE_URL = 'https://1.1.1.1/cdn-cgi/trace';
const COUNTRY_IS_URL = 'https://api.country.is';
const LISTEN_TIMEOUT = 20_000;
const execFileAsync = promisify(execFile);

export function assetName() {
  const os_ = process.platform === 'android' ? 'linux' : process.platform;
  const arch = process.arch;
  const map = {
    'linux-x64': 'linux-64', 'linux-ia32': 'linux-32', 'linux-arm64': 'linux-arm64-v8a',
    'linux-arm': 'linux-arm32-v7a', 'linux-ppc64': 'linux-ppc64', 'linux-s390x': 'linux-s390x',
    'linux-riscv64': 'linux-riscv64', 'darwin-x64': 'macos-64', 'darwin-arm64': 'macos-arm64-v8a',
    'win32-x64': 'windows-64', 'win32-ia32': 'windows-32', 'win32-arm64': 'windows-arm64-v8a',
  };
  const tag = map[`${os_}-${arch}`];
  if (!tag) throw NError.fetch(`no Xray release for ${os_}/${arch}`);
  return `Xray-${tag}.zip`;
}

function binaryName() { return process.platform === 'win32' ? 'xray.exe' : 'xray'; }

function cacheDir(version) {
  const env = process.env.V2KEYLIB_XRAY_DIR;
  if (env && env.trim()) return path.join(env, version);
  const xdg = process.env.XDG_CACHE_HOME;
  if (xdg && xdg.trim()) return path.join(xdg, 'v2keylib', 'xray', version);
  const home = process.env.HOME || process.env.USERPROFILE;
  if (!home) throw NError.fetch('no HOME for Xray cache');
  return path.join(home, '.cache', 'v2keylib', 'xray', version);
}

function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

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
      const name = buf.subarray(nameStart, nameStart + nameLen).toString('utf8');
      if (name.endsWith(binaryName())) {
        const dataStart = nameStart + nameLen + extraLen;
        const data = buf.subarray(dataStart, dataStart + compSize);
        if (method === 0) return data;
        if (method === 8) return inflateRawSync(data);
      }
    } catch {}
    off = idx + 4;
  }
  throw NError.fetch(`no ${binaryName()} inside the archive`);
}

// ✅ Восстановленный экспорт Xray
export class Xray {
  constructor(binaryPath, version) { this.path = binaryPath; this.version = version; }
  static system() {
    const env = process.env.PATH || '';
    const sep = process.platform === 'win32' ? ';' : ':';
    for (const dir of env.split(sep)) {
      const candidate = path.join(dir, binaryName());
      try { if (fs.statSync(candidate).isFile()) return new Xray(candidate, 'system'); } catch {}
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
  constructor(child, socks, dir) {
    this.child = child;
    this.socks = socks;
    this.dir = dir;
    this._closed = false;
  }

  /**
   * @param {Node} node - проверяемый узел
   * @param {Xray} xray
   * @param {Node|null} upstreamNode - VLESS-узел для цепочки (необязательно)
   */
  static async open(node, xray, upstreamNode = null) {
    const socksPort = await freePort();
    const config = upstreamNode
      ? buildChainedConfig(node, upstreamNode, socksPort)
      : probeConfig(node, socksPort);

    const dir = privateDir();
    const configPath = path.join(dir, 'config.json');
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2));

    const child = spawn(xray.path, ['run', '-c', configPath], {
      stdio: ['ignore', 'ignore', 'ignore'],
      detached: false,
    });
    activeChildren.add(child);
    child.on('exit', () => activeChildren.delete(child));

    const socksAddr = `127.0.0.1:${socksPort}`;
    try {
      await waitForListener(child, socksPort);
    } catch (e) {
      try { child.kill('SIGKILL'); } catch {}
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      throw e;
    }
    return new Tunnel(child, socksAddr, dir);
  }

  async exitIp(timeoutMs = 10_000) { return await exitIpViaSocks(this.socks, timeoutMs); }

  async latency(url, bytes = 1_000_000, timeoutMs = 8_000) {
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
      return Date.now() - started;
    } catch (e) {
      return null;
    }
  }

  async latencyMedian(url, tries = 3, timeoutMs = 8_000) {
    const quick = Math.min(timeoutMs, 5000);
    const times = [];
    for (let i = 0; i < tries; i++) {
      const t = await this.latency(url, 1_000_000, i === 0 ? quick : timeoutMs);
      if (t != null) times.push(t);
      else if (i === 0) return null;
      if (i < tries - 1) await new Promise(r => setTimeout(r, 200));
    }
    if (times.length < 2) return null;
    times.sort((a, b) => a - b);
    return times[Math.floor(times.length / 2)];
  }

  async speed(urls, targetBytes = 5_000_000, timeoutMs = 10_000) {
    const target = Math.max(1, targetBytes);
    const secs = Math.max(3, Math.floor(timeoutMs / 1000));
    let best = 0;
    for (const url of urls) {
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
        if (!Number.isFinite(bps) || bps <= 0) continue;
        const mbps = bps * 8 / 1e6;
        if (mbps > best) best = mbps;
      } catch (e) {}
    }
    return best > 0 ? best : null;
  }

  close() {
    if (this._closed) return;
    this._closed = true;
    try { this.child.kill('SIGKILL'); } catch {}
    try { fs.rmSync(this.dir, { recursive: true, force: true }); } catch {}
    activeChildren.delete(this.child);
  }
}

function buildChainedConfig(node, upstreamNode, socksPort) {
  const proxy = outboundBody(node);
  proxy.tag = 'proxy';
  proxy.proxySettings = { tag: 'upstream' };

  const upstream = outboundBody(upstreamNode);
  upstream.tag = 'upstream';

  return {
    log: { loglevel: 'error' },
    inbounds: [{
      tag: 'in',
      listen: '127.0.0.1',
      port: socksPort,
      protocol: 'socks',
      settings: { auth: 'noauth', udp: false },
    }],
    outbounds: [proxy, upstream, { tag: 'direct', protocol: 'freedom' }],
    routing: {
      rules: [
        { type: 'field', inboundTag: ['in'], outboundTag: 'proxy' },
      ],
    },
  };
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

function socksAgent(socksAddr) { return new SocksProxyAgent('socks5h://' + socksAddr); }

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
    res.on('data', d => {
      chunks.push(d);
      got += d.length;
      if (maxBytes && got >= maxBytes) res.destroy();
    });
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
  const out = {};
  for (const line of text.split('\n')) {
    const i = line.indexOf('=');
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

// ✅ Экспорт exitIpViaSocks
export async function exitIpViaSocks(socksAddr, timeoutMs = 10_000) {
  const agent = socksAgent(socksAddr);
  const attempts = [
    { url: EXIT_URL, parse: async (res) => {
      const text = await readBody(res, 8192);
      const j = JSON.parse(text);
      if (j.status && j.status !== 'success') throw new Error(j.message || 'ip-api failed');
      return {
        ip: j.query,
        country: j.countryCode || j.country || null,
        city: j.city || null,
        isp: j.isp || null,
        hosting: j.hosting === true,
      };
    }},
    ...EXIT_FALLBACKS.map(url => ({
      url,
      parse: async (res) => {
        const text = (await readBody(res, 256)).trim();
        return { ip: text, country: null, city: null, isp: null, hosting: false };
      },
    })),
  ];

  for (const attempt of attempts) {
    try {
      const res = await raceTimeout(httpGet(attempt.url, { agent }), timeoutMs, () => new Error('exit timeout'));
      if (res.statusCode < 200 || res.statusCode >= 300) { res.destroy(); continue; }
      const result = await attempt.parse(res);
      if (result.ip) {
        // Дополнительно можно обогатить страной через country.is, но в оригинале это делалось отдельно
        return result;
      }
    } catch (e) {}
  }
  return null;
}

// ✅ Экспорт baselineSpeed
export async function baselineSpeed(urls, bytes, timeoutMs) {
  for (const url of urls) {
    try {
      const started = Date.now();
      const res = await raceTimeout(httpGet(url, { headers: { Range: 'bytes=0-' + (bytes - 1) } }), timeoutMs);
      if (res.statusCode < 200 || res.statusCode >= 300) { res.destroy(); continue; }
      const body = await readBody(res, bytes);
      const elapsed = (Date.now() - started) / 1000;
      if (elapsed <= 0 || !body.length) continue;
      const mbps = (body.length * 8 / 1e6) / elapsed;
      return mbps;
    } catch (e) {}
  }
  return null;
}
