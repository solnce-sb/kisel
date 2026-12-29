export const Status = {
  published: () => ({ kind: 'published' }),
  blacklisted: (address, listEntry) => ({ kind: 'blacklisted', address, listEntry }),
  dead: (reason) => ({ kind: 'dead', reason }),
  tooSlow: (mbps, floor) => ({ kind: 'tooSlow', mbps, floor })
};

export function isPublished(s) { return s.kind === 'published'; }
export function isDead(s) { return s.kind === 'dead' || s.kind === 'blacklisted'; }
export function reasonOf(s) {
  switch (s.kind) {
    case 'published': return 'ok';
    case 'blacklisted': return `blacklisted ${s.address} (${s.listEntry})`;
    case 'dead': return s.reason;
    case 'tooSlow': return `${s.mbps.toFixed(1)} Mbit/s < ${s.floor.toFixed(1)} Mbit/s`;
  }
}

export class Checked {
  constructor({ node, source, exitIp = null, country = null, latency = null, mbps = null, status }) {
    Object.assign(this, { node, source, exitIp, country, latency, mbps, status });
  }
  isPublished() { return isPublished(this.status); }
}

export class SourceStat {
  constructor({ name, url }) {
    this.name = name; this.url = url;
    this.rawLinks = 0; this.parsed = 0; this.unique = 0;
    this.alive = 0; this.passed = 0;
    this.error = null; this.fetchMs = 0;
  }
  yieldPercent() { return this.unique === 0 ? 0 : this.passed * 100 / this.unique; }
  usable() { return this.error == null && this.parsed > 0; }
}

export class ProtocolCounts {
  constructor() { this.vless = 0; this.ss = 0; this.trojan = 0; this.vmess = 0; this.hy2 = 0; this.other = 0; }
  static of(nodes) {
    const c = new ProtocolCounts();
    for (const n of nodes) {
      const p = n.protocol;
      if (p === 'vless') c.vless++;
      else if (p === 'vmess') c.vmess++;
      else if (p === 'trojan') c.trojan++;
      else if (p === 'ss') c.ss++;
      else if (p === 'hy2') c.hy2++;
      else c.other++;
    }
    return c;
  }
  total() { return this.vless + this.vmess + this.trojan + this.ss + this.hy2 + this.other; }
  asJson() {
    const o = { vless: this.vless, vmess: this.vmess, trojan: this.trojan, ss: this.ss, hy2: this.hy2 };
    if (this.other > 0) o.other = this.other;
    return o;
  }
}

export class Outcome {
  constructor() {
    this.xrayVersion = '';
    this.totalCfg = 0;
    this.totalParsedCfg = 0;
    this.totalMergedCfg = 0;
    this.totalDeadCfg = 0;
    this.totalBlacklistedCfg = 0;
    this.totalTooSlowCfg = 0;
    this.publishedTotal = 0;
    this.xrayNodes = [];
    this.xrayCounts = new ProtocolCounts();
    this.baselineMbps = null;
    this.thresholdMbps = 0;
    this.startedAt = Date.now();
    this.elapsedMs = 0;
    this.autoBlacklistAdded = 0;
    this.upstreamFailed = false;
    this.upstreamError = null;
    this.verifyAttempted = 0;
    this.verifyPassed = 0;
    this.verifyFailed = 0;
    this.verifySkippedReason = null;
    // NEW: fat
    this.fatSourceCount = 0;
    this.fatCandidateCount = 0;
    this.normalCandidateCount = 0;
    this.fatSkippedByTimeout = 0;
    this.autoTimeoutAdded = 0;
  }
  totalXrayCfg() { return this.xrayNodes.length; }
}
