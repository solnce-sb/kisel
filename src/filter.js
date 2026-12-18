// Ported from v2keylib/src/filter (partial)

const STUB_ADDRESSES = new Set([
  '0.0.0.0', '127.0.0.1', '::1', '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4',
  '9.9.9.9', '::', 'localhost', 'example.com',
]);

export function dedup(nodes) {
  const seen = new Set();
  const out = [];
  for (const n of nodes) {
    const k = n.strictKey();
    if (!seen.has(k)) { seen.add(k); out.push(n); }
  }
  return out;
}

export function dedupByEndpoint(nodes) {
  const seen = new Set();
  const out = [];
  for (const n of nodes) {
    const k = `${n.address}:${n.port}`;
    if (!seen.has(k)) { seen.add(k); out.push(n); }
  }
  return out;
}

export function dropIps(nodes, matchers) {
  return nodes.filter(n => {
    const addr = n.address;
    if (!addr) return true;
    return !matchers.some(m => m.matches(addr));
  });
}

export function keepPorts(nodes, ports) {
  const set = new Set(ports);
  return nodes.filter(n => set.has(n.port));
}

export function keepProtocols(nodes, protocols) {
  const set = new Set(protocols);
  return nodes.filter(n => set.has(n.protocol));
}

export function keepByName(nodes, needles) {
  const lower = needles.map(x => x.toLowerCase());
  return nodes.filter(n => {
    const label = (n.label || '').toLowerCase();
    return lower.some(needle => label.includes(needle));
  });
}

export function isStub(node) {
  return STUB_ADDRESSES.has(String(node.address || '').toLowerCase());
}

export function cleanStubs(nodes) {
  return nodes.filter(n => !isStub(n));
}
