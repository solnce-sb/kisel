import { humanDuration, humanMbps } from './util.js';

export class Summary {
  constructor({ outcome, stats, files, sourcesTotal, sourcesUsed, duplicates, truncated }) {
    Object.assign(this, { outcome, stats, files, sourcesTotal, sourcesUsed, duplicates, truncated });
  }
  render() {
    const o = this.outcome;
    const lines = [];
    lines.push('KiselParser (Node.js port)');
    if (o.upstreamFailed) {
      lines.push(`upstream: FAILED (${o.upstreamError}) — probes ran direct from runner`);
    }
    lines.push(`sources: ${this.sourcesTotal} listed, ${this.sourcesUsed} answered`);
    lines.push(`configs: ${o.totalCfg} seen, ${o.totalParsedCfg} parsed, ${o.totalMergedCfg} merged (${this.duplicates} duplicates, ${this.truncated} cut by --max-nodes)`);
    if (o.fatSourceCount > 0) {
      lines.push(`fat: ${o.fatSourceCount} source(s), ${o.fatCandidateCount} candidate(s), ${o.fatSkippedByTimeout} skipped by timeout, +${o.autoTimeoutAdded} added to auto-timeout`);
    }
    const baseline = o.baselineMbps != null ? `${humanMbps(o.baselineMbps)} Mbit/s` : 'not measured';
    if (o.thresholdMbps <= 0) lines.push(`line: ${baseline}; speed filter disabled`);
    else lines.push(`line: ${baseline}; published nodes must reach ${humanMbps(o.thresholdMbps)} Mbit/s`);
    lines.push(`result: ${o.publishedTotal} of ${o.totalMergedCfg} published (${o.xrayNodes.length} Xray)`);
    lines.push(`rejected: ${o.totalDeadCfg} dead, ${o.totalTooSlowCfg} too slow, ${o.totalBlacklistedCfg} blacklisted`);
    if (o.autoBlacklistAdded > 0) {
      lines.push(`auto-blacklist: +${o.autoBlacklistAdded} new IP(s) added (explicit refused)`);
    }
    if (o.verifyAttempted > 0) {
      lines.push(`verify: ${o.verifyPassed}/${o.verifyAttempted} passed, ${o.verifyFailed} failed`);
    } else if (o.verifySkippedReason) {
      lines.push(`verify: skipped (${o.verifySkippedReason})`);
    }
    lines.push(`protocols: ${o.xrayCounts.vless} vless, ${o.xrayCounts.vmess} vmess, ${o.xrayCounts.trojan} trojan, ${o.xrayCounts.ss} ss, ${o.xrayCounts.hy2} hy2`);
    lines.push(`elapsed: ${humanDuration(o.elapsedMs)}`);

    const useful = this.stats.filter(s => s.passed > 0).sort((a, b) => b.passed - a.passed || a.name.localeCompare(b.name));
    lines.push('');
    if (useful.length === 0) lines.push('most useful sources: none produced a published node');
    else {
      lines.push('most useful sources:');
      for (const s of useful.slice(0, 5)) {
        const tag = s.isFat ? '[FAT] ' : '';
        lines.push(`  ${tag}${s.name.padEnd(18)} ${s.passed} passed of ${s.unique} (${s.alive} answered)`);
      }
    }
    lines.push('');
    for (const k of ['default', 'meta', 'dead', 'report', 'probe', 'autoBlacklist', 'autoTimeout', 'hardChecked']) {
      if (this.files[k]) lines.push(`wrote ${this.files[k]}`);
    }
    return lines.join('\n');
  }
}
