import net from 'node:net';
import { spawn } from 'node:child_process';

export async function tcpProbe(host, port, timeoutMs = 3000) {
  const started = Date.now();
  return await new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port });
    const timer = setTimeout(() => { sock.destroy(); reject(new Error(`timeout ${timeoutMs}ms`)); }, timeoutMs);
    sock.once('connect', () => { clearTimeout(timer); sock.destroy(); resolve(Date.now() - started); });
    sock.once('error', e => { clearTimeout(timer); reject(e); });
  });
}

export async function icmpProbe(host, timeoutMs = 3000) {
  const seconds = Math.max(1, Math.min(60, Math.ceil(timeoutMs / 1000)));
  const attempts = process.platform === 'win32'
    ? [['-n', '1', '-w', String(seconds * 1000), host], [host]]
    : [['-n', '-q', '-c', '1', '-W', String(seconds), host], ['-n', '-c', '1', host], ['-c', '1', host]];

  let lastErr = `ping unavailable for ${host}`;
  for (const args of attempts) {
    const code = await new Promise(resolve => {
      const p = spawn('ping', args, { stdio: ['ignore', 'ignore', 'pipe'] });
      let stderr = '';
      p.stderr.on('data', d => stderr += d.toString());
      p.on('error', e => { lastErr = e.message; resolve(-1); });
      const hardKill = setTimeout(() => { try { p.kill('SIGKILL'); } catch {} }, timeoutMs * 2 + 5000);
      p.on('close', c => { clearTimeout(hardKill); if (c !== 0) lastErr = stderr.trim() || `ping exit ${c}`; resolve(c); });
    });
    if (code === 0) return 0;
    if (/unknown option|bad option|invalid option|usage:/i.test(lastErr)) continue;
    break;
  }
  throw new Error(`icmp ${host}: ${lastErr}`);
}
