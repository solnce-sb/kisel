import path from 'node:path';

export const SPEED_FLOOR_MBPS = 15.0;
export const SPEED_BYTES = 10_000_000;
export const NODE_TIMEOUT = 20_000;

export class Settings {
  constructor() {
    this.sources = 'sources.txt';
    this.sourcesInline = null;
    this.tg = 'tg.txt';
    this.blacklist = 'blacklist.txt';
    this.sniFile = 'sni.txt';
    this.upstreamProxies = [];
    this.verifyEnabled = false;
    this.verifyProxies = [];
    this.autoBlacklistEnabled = true;
    this.fatEnabled = true;                 // NEW
    this.fatSourcesInline = null;           // NEW: текст источников жирных из env FAT_SOURCES_LIST
    this.outDir = 'sub';
    this.maxNodes = null;
    this.perSource = 0;
    this.maxSources = 0;
    this.concurrency = 6;
    this.speedConcurrency = 1;
    this.fetchConcurrency = 8;
    this.nodeTimeout = NODE_TIMEOUT;
    this.exitTimeout = NODE_TIMEOUT;
    this.latencyUrl = 'https://www.gstatic.com/generate_204';
    this.latencyTimeout = 8_000;
    this.maxLatencyMs = 5_000;
    this.speedUrls = [
      'https://speed.cloudflare.com/__down?bytes=10000000',
      'https://proof.ovh.net/files/10Mb.dat',
      'https://ash-speed.hetzner.com/10MB.bin'
    ];
    this.speedTimeout = 20_000;
    this.speedBytes = SPEED_BYTES;
    this.thresholdMbps = SPEED_FLOOR_MBPS;
    this.speedEnabled = true;
    this.name = 'Kisel';
    this.announce = null;
    this.seed = 0;
    this.dryRun = false;
    this.resume = false;
    this.retryDead = 0;
    this.quiet = false;
  }
  effectiveThreshold(baselineMbps) {
    if (!this.speedEnabled) return 0.0;
    if (baselineMbps != null && baselineMbps < this.thresholdMbps) {
      return Math.max(baselineMbps * 0.75, 1.0);
    }
    return this.thresholdMbps;
  }
  deadline() { return this.nodeTimeout + this.exitTimeout + this.latencyTimeout + this.speedTimeout; }
  deadPath() { return path.join(this.outDir, 'dead.txt'); }
  reportPath() { return path.join(this.outDir, 'source_report.txt'); }
}
