import fs from 'node:fs';
import { Settings } from './settings.js';
import { NError } from './error.js';
import { loadConfig } from './config.js';

export const VERSION = '0.2.0';
export const DEFAULT_CONFIG = 'configuration.toml';

export const HELP = `KiselParser (Node.js port, Xray-only)

USAGE:
  Kisel [OPTIONS]

INPUT:
  --config PATH           settings (default: configuration.toml)
  --sources PATH          source list (default: sources.txt)
  --tg PATH               telegram channels (default: tg.txt)
  --blacklist PATH        IP/CIDR blacklist (default: blacklist.txt)
  --sni PATH              SNI override value file (default: sni.txt)
  --max-nodes N           stop after N candidates
  --per-source N          global cap per source (each source line can override with smaller limit)
  --max-sources N         fetch at most N sources
  --resume                skip links already in <out>/dead.txt
  --retry-dead N          extra attempts for dead

PROBING:
  --upstream-proxy URL    chain all probes through this proxy (repeatable)
  --concurrency N
  --speed-concurrency N
  --timeout SECS
  --exit-timeout SECS
  --fetch-concurrency N
  --latency-url URL
  --speed-url URL         repeatable
  --speed-timeout SECS
  --speed-bytes N
  --threshold MBPS
  --no-speed

VERIFY:
  --verify                enable verify pass (override TOML [verify] enabled)
  --no-verify             disable verify pass (override TOML [verify] enabled)
  --verify-proxy URL      verify proxy URL (repeatable); overrides env VERIFY_PROXY

BLACKLIST:
  --auto-blacklist        enable auto-blacklist (override TOML [blacklist] auto)
  --no-auto-blacklist     disable auto-blacklist (override TOML [blacklist] auto)

FAT (big subscriptions):
  --fat                   enable fat subscriptions (override TOML [fat] enabled)
  --no-fat                disable fat subscriptions (override TOML [fat] enabled)

OUTPUT:
  --out DIR
  --dry-run
  --quiet

OTHER:
  --seed N
  -h, --help
  -V, --version

ENVIRONMENT:
  SOURCES_LIST            if set (non-empty), overrides --sources file
  UPSTREAM_PROXY          newline-separated list of upstream proxies (or single URL)
  VERIFY_PROXY            newline-separated list of verify proxies (or single URL)
  FAT_SOURCES_LIST        newline-separated list of FAT source lines (same format as SOURCES_LIST)
                          only used when fat is enabled

SOURCES FORMAT:
  Each line in sources.txt / SOURCES_LIST:
    <url>                 name = url, no limit
    <name> <url>          name, no limit
    <name> <limit> <url>  name, limit=N nodes max from this source
  Comments (#) and empty lines are ignored.
`;

function num(raw, flag) {
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n)) throw NError.config(`${flag}: not a whole number: ${raw}`);
  return n;
}
function secs(raw, flag) {
  const n = Number(raw);
  if (!Number.isFinite(n)) throw NError.config(`${flag}: not a number: ${raw}`);
  return n * 1000;
}
function configPath(args) {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--config') return args[i + 1];
    if (args[i].startsWith('--config=')) return args[i].slice('--config='.length);
  }
  return null;
}

export function parse(argv) {
  if (argv.some(a => a === '-h' || a === '--help')) return { kind: 'help' };
  if (argv.some(a => a === '-V' || a === '--version')) return { kind: 'version' };

  const explicit = configPath(argv);
  let s;
  if (explicit) s = loadConfig(explicit);
  else if (fs.existsSync(DEFAULT_CONFIG)) s = loadConfig(DEFAULT_CONFIG);
  else s = new Settings();

  let speedUrlsGiven = false;
  let upstreamFlagGiven = false;
  let verifyProxiesFlagGiven = false;
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i];
    let flag = arg, inline = null;
    if (arg.startsWith('--') && arg.includes('=')) {
      const [f, ...rest] = arg.split('=');
      flag = f; inline = rest.join('=');
    }
    const value = (name) => {
      if (inline != null) return inline;
      i++;
      if (i >= argv.length) throw NError.config(`${name} needs a value`);
      return argv[i];
    };
    switch (flag) {
      case '--config': value('--config'); break;
      case '--sources': s.sources = value('--sources'); break;
      case '--tg': s.tg = value('--tg'); break;
      case '--blacklist': s.blacklist = value('--blacklist'); break;
      case '--sni': s.sniFile = value('--sni'); break;
      case '--upstream-proxy': {
        if (!upstreamFlagGiven) { s.upstreamProxies = []; upstreamFlagGiven = true; }
        s.upstreamProxies.push(value('--upstream-proxy')); break;
      }
      case '--verify': s.verifyEnabled = true; break;
      case '--no-verify': s.verifyEnabled = false; break;
      case '--verify-proxy': {
        if (!verifyProxiesFlagGiven) { s.verifyProxies = []; verifyProxiesFlagGiven = true; }
        s.verifyProxies.push(value('--verify-proxy')); break;
      }
      case '--auto-blacklist': s.autoBlacklistEnabled = true; break;
      case '--no-auto-blacklist': s.autoBlacklistEnabled = false; break;
      case '--fat': s.fatEnabled = true; break;
      case '--no-fat': s.fatEnabled = false; break;
      case '--out': s.outDir = value('--out'); break;
      case '--max-nodes': s.maxNodes = num(value('--max-nodes'), '--max-nodes'); break;
      case '--per-source': s.perSource = num(value('--per-source'), '--per-source'); break;
      case '--max-sources': s.maxSources = num(value('--max-sources'), '--max-sources'); break;
      case '--concurrency': s.concurrency = num(value('--concurrency'), '--concurrency'); break;
      case '--speed-concurrency': s.speedConcurrency = num(value('--speed-concurrency'), '--speed-concurrency'); break;
      case '--fetch-concurrency': s.fetchConcurrency = num(value('--fetch-concurrency'), '--fetch-concurrency'); break;
      case '--timeout': s.nodeTimeout = secs(value('--timeout'), '--timeout'); break;
      case '--exit-timeout': s.exitTimeout = secs(value('--exit-timeout'), '--exit-timeout'); break;
      case '--latency-url': s.latencyUrl = value('--latency-url'); break;
      case '--latency-timeout': s.latencyTimeout = secs(value('--latency-timeout'), '--latency-timeout'); break;
      case '--max-latency': s.maxLatencyMs = num(value('--max-latency'), '--max-latency'); break;
      case '--speed-url':
        if (!speedUrlsGiven) { s.speedUrls = []; speedUrlsGiven = true; }
        s.speedUrls.push(value('--speed-url')); break;
      case '--speed-timeout': s.speedTimeout = secs(value('--speed-timeout'), '--speed-timeout'); break;
      case '--speed-bytes': s.speedBytes = num(value('--speed-bytes'), '--speed-bytes'); break;
      case '--threshold': {
        const v = Number(value('--threshold'));
        if (!Number.isFinite(v)) throw NError.config(`--threshold: not a number`);
        s.thresholdMbps = v; break;
      }
      case '--seed': s.seed = Number(value('--seed')) || 0; break;
      case '--no-speed': s.speedEnabled = false; break;
      case '--dry-run': s.dryRun = true; break;
      case '--resume': s.resume = true; break;
      case '--retry-dead': s.retryDead = num(value('--retry-dead'), '--retry-dead'); break;
      case '--quiet': s.quiet = true; break;
      default: throw NError.config(`unknown option: ${flag} (try --help)`);
    }
    i++;
  }
  if (s.fetchConcurrency === 0) s.fetchConcurrency = 1;

  if (process.env.SOURCES_LIST && process.env.SOURCES_LIST.trim()) {
    s.sourcesInline = process.env.SOURCES_LIST;
  }
  if (!upstreamFlagGiven && process.env.UPSTREAM_PROXY && process.env.UPSTREAM_PROXY.trim()) {
    const list = process.env.UPSTREAM_PROXY.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    if (list.length) s.upstreamProxies = list;
  }
  if (!verifyProxiesFlagGiven && process.env.VERIFY_PROXY && process.env.VERIFY_PROXY.trim()) {
    const list = process.env.VERIFY_PROXY.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    if (list.length) s.verifyProxies = list;
  }
  // NEW: FAT_SOURCES_LIST
  if (process.env.FAT_SOURCES_LIST && process.env.FAT_SOURCES_LIST.trim()) {
    s.fatSourcesInline = process.env.FAT_SOURCES_LIST;
  }

  return { kind: 'run', settings: s };
}
