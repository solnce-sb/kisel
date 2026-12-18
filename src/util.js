import fs from 'node:fs';
import path from 'node:path';
import { NError } from './error.js';

export function humanDuration(ms) {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}
export function humanMbps(v) { return v.toFixed(1); }

export function readText(p) {
  try { return fs.readFileSync(p, 'utf8'); }
  catch (e) { throw NError.io(p, e); }
}
export function writeText(p, body) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, body);
}
export function fileExists(p) { try { return fs.existsSync(p); } catch { return false; } }

export function chunks(arr, size) {
  const out = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}

export async function buffered(items, fn, concurrency) {
  const results = new Array(items.length);
  let next = 0;
  const workers = Array(Math.min(Math.max(1, concurrency), items.length || 1))
    .fill(0)
    .map(async () => {
      while (true) {
        const i = next++;
        if (i >= items.length) return;
        try { results[i] = await fn(items[i], i); }
        catch (e) { results[i] = { __error: e }; }
      }
    });
  await Promise.all(workers);
  return results;
}

export function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

export function withTimeout(promise, ms, onTimeout) {
  let timer;
  const t = new Promise((_, rej) => {
    timer = setTimeout(() => {
      try { rej(onTimeout ? onTimeout() : new Error('timeout')); }
      catch (e) { rej(e); }
    }, ms);
  });
  return Promise.race([promise, t]).finally(() => clearTimeout(timer));
}
