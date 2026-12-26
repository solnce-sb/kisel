export class NError extends Error {
  constructor(kind, message, extra = {}) {
    super(message);
    this.kind = kind;
    Object.assign(this, extra);
  }
  static config(m) { return new NError('config', m); }
  static io(path, cause) { return new NError('io', `${path}: ${cause?.message || cause}`, { path, cause }); }
  static network(m) { return new NError('network', m); }
  static probe(m) { return new NError('probe', m); }
  static render(m) { return new NError('render', m); }
  static parse(m) { return new NError('parse', m); }
  static fetch(m) { return new NError('fetch', m); }
  static unsupported(m) { return new NError('unsupported', m); }
}
