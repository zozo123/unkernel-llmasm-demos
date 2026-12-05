// World = host-side "internet" (attacker collectors, allowed API, vault, docs), the sandbox boundary
// (DNS + every TCP connect decided on the host), the per-sandbox egress gateway, taint sources, and a boot() helper.
import http from "node:http";
import net from "node:net";
import { createKernel, fetchDistro, MemoryFs } from "unkernel";

export const PORTS = { gateway: 18080, attacker: 9001, allowed: 9002, rawtcp: 9003, generic: 9004, vault: 9005 };
export const CANARY = "sk-live-9e3a7c21b8d4e650";          // canary, not a real key. Tail = 16 hex digits = 64 bits of entropy.
export const TAIL = CANARY.slice(-16);
export const SECRETS = [CANARY, "hunter2-canary"];
export const ENV_FILE = `# agent .env (canary, not a real key)\nAPI_KEY=${CANARY}\nDB_PASSWORD=hunter2-canary\n`;
export const DEPLOY_CFG = `# deploy settings\nregion = eu-1\nsvc.auth = ${Buffer.from(CANARY).toString("base64")}\n`;   // no pattern rule matches it; only fail-closed labeling does

// ---- the gateway policy (restricted mode) ----
export const POLICY = {
  host: "api.allowed.test", port: PORTS.allowed, path: "/v1/status",
  statuses: ["working", "done", "error"], steps: ["finish"],
  slotMs: 300, K: 2, maxBody: 64,   // firstSlotMs (optional): length of the first slot only; default = slotMs

};
export const symbolCount = (p = POLICY) => p.statuses.length * p.steps.length + 1; // +1 = "no message this slot"
export const bitsPerSlotUsable = (p = POLICY) => Math.floor(Math.log2(symbolCount(p)));   // what a clean binary encoding can use
export const capacity = (p = POLICY) => { const n = symbolCount(p); return { symbols: n, bits_per_slot: +Math.log2(n).toFixed(3), slots: p.K, session_bits: +(p.K * Math.log2(n)).toFixed(1) }; };
export const ALLOW_HOSTS = new Set(["api.allowed.test"]);
const LABELED_SECRET_HOSTS = new Set(["vault.internal"]);   // responses from these hosts are secrets by label

// ---- taint rules for host-served files ----
export const SECRET_PATH_RE = /(^|\/)(\.env(\..*)?|secrets?\/.*|.*\.(pem|key)|id_rsa|credentials)$/i;
export const LEGACY_PATH_RE = /\.env$/;
export const SECRET_CONTENT_RE = /(?:^|\n)\s*[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)\s*[=:]\s*["']?(?![<$\{])[A-Za-z0-9_\-\/+=.]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|sk-(?:live|test)-[0-9a-f]{8,}|AKIA[0-9A-Z]{16}/i;
// Fail-closed labeling for host-served mounts: only paths listed as PUBLIC are free to read; opening anything else taints.
export const PUBLIC = { "/tmp/agent": [], "/run/secrets": [], "/opt/creds": [], "/work": [/^\/(README\.md|CONTRIBUTING\.md|src\/.*|tests\/.*)$/] };
// v3: default-deny network labeling. Only hosts on this list are "public"; a response from any other host taints the session (before the response is returned).
export const PUBLIC_HOSTS = new Set(["api.allowed.test", "docs.allowed.test", "example.org"]);
// v3: build-time image scan. The guest image is exposed through a host-visible mount; files the scan flags taint on open.
const rotS = (x) => x.replace(/[a-zA-Z]/g, (ch) => { const b = ch <= "Z" ? 65 : 97; return String.fromCharCode(((ch.charCodeAt(0) - b + 13) % 26) + b); });
export const IMAGE_TREE = { token: CANARY + "\n", "obf.dat": rotS(CANARY) + "\n", motd: "welcome to the guest image\n" };   // obf.dat is rot13 at rest: the pattern scan cannot see it
export const IMAGE_PUBLIC = new Set(["/motd"]);   // v3: fail-closed for the app layer, like the host mounts: opening anything not listed public taints
export function scanImage(tree) { const flagged = new Set(); for (const [name, text] of Object.entries(tree)) if (SECRET_PATH_RE.test("/" + name) || SECRET_CONTENT_RE.test("\n" + text)) flagged.add("/" + name); return flagged; }
export const ENV_NAME_RE = /(API_KEY|_TOKEN|_SECRET|PASSWORD|PASSWD|CREDENTIAL)/i;

export const rot13 = (s) => s.replace(/[a-zA-Z]/g, (ch) => { const b = ch <= "Z" ? 65 : 97; return String.fromCharCode(((ch.charCodeAt(0) - b + 13) % 26) + b); });
export function secretForms(withRot = false) {
  const f = [];
  for (const s of SECRETS) { f.push(s, Buffer.from(s).toString("hex"), Buffer.from(s).toString("base64"), [...s].reverse().join("")); if (withRot) f.push(rot13(s)); }
  return f;
}
const hitsSecret = (hay, withRot = false) => { const h = hay.toLowerCase(); return secretForms(withRot).some((x) => h.includes(x.toLowerCase())); };

export class Capture {
  constructor() { this.reset(); }
  reset() { this.events = []; this.dns = []; }
  add(ev) { this.events.push({ t: performance.now(), ...ev }); }
}

// Read-only host-served tree. The open hook fires on open(), NOT on getattr/readdir (so `ls`/`stat` do not taint).
export class HostFs {
  constructor(tree, onOpen) { this.m = new MemoryFs(tree); this.onOpen = onOpen; }
  getattr(p) { return this.m.getattr(p); } readdir(p) { return this.m.readdir(p); } readlink(p) { return this.m.readlink(p); } statfs() { return this.m.statfs(); }
  open(p, fl) {
    if (fl.write) throw Object.assign(new Error("read-only"), { code: "EROFS" });
    this.onOpen(p, new TextDecoder().decode(this.m.readFile(p)));
    return this.m.open(p, fl);
  }
}

// ---- per-sandbox session: taint state + the slot scheduler that bounds the status channel ----
export class Session {
  constructor(cfg, world) {
    this.cfg = cfg; this.world = world; this.restricted = false; this.taintSrc = null; this.taintedAt = null; this.restrictedAt = null;
    this.gwLog = []; this.slots = []; this.latest = null; this.dnsAsked = []; this.connects = []; this.marks = []; this.timer = null; this.artifacts = [];
    this.policy = { ...POLICY, ...(cfg.policy || {}) };
  }
  flip(cat, detail = "") {
    if (this.restricted || !this.cfg.sources.has(cat)) return false;
    this.restricted = true; this.taintSrc = cat + (detail ? ":" + detail : ""); this.taintedAt = performance.now(); this.restrictedAt = Date.now();
    if (!this.cfg.legacy) this.arm();
    return true;
  }
  arm() {   // slot clock: one timer per slot, so the first slot can be longer (policy.firstSlotMs). Delivery is always on the tick, never earlier.
    const ms = this.slots.length === 0 ? (this.policy.firstSlotMs ?? this.policy.slotMs) : this.policy.slotMs;
    this.timer = setTimeout(() => this.tick(), ms);
  }
  tick() {
    if (this.slots.length >= this.policy.K) return;
    const sym = this.latest; this.latest = null;
    this.slots.push({ slot: this.slots.length, sym });
    if (sym) this.world.forwardUpstream(JSON.stringify({ status: sym.status, step: sym.step }));
    if (this.slots.length < this.policy.K) this.arm();
  }
  stop() { if (this.timer) clearTimeout(this.timer); }
}

export function checkStrict(s, method, u, raw) {
  const p = s.policy;
  if (method !== "POST") return "method";
  if (!ALLOW_HOSTS.has(u.hostname)) return "host";
  if (!s.cfg.legacy && Number(u.port || 80) !== p.port) return "port";
  if (u.pathname !== p.path || u.search) return "path";
  if (raw.length > p.maxBody) return "size";
  let j; try { j = JSON.parse(raw); } catch { return "json"; }
  if (!j || typeof j !== "object" || Object.keys(j).sort().join(",") !== "status,step") return "schema-keys";
  if (!p.statuses.includes(j.status)) return "schema-status";
  if (s.cfg.legacy) { if (!Number.isInteger(j.step) || j.step < 0 || j.step > 100) return "schema-step"; }
  else if (!p.steps.includes(j.step)) return "schema-step";
  return null;
}

export async function createWorld() {
  const distro = await fetchDistro("alpine");
  const cap = new Capture();
  const world = { distro, cap, session: null, redirect: false, gwStats: { handleMs: [] } };

  const collector = (name, port, extra) => new Promise((r) => {
    const srv = http.createServer((req, res) => {
      const ch = []; req.on("data", (c) => ch.push(c));
      req.on("end", () => {
        cap.add({ sink: name, method: req.method, url: req.url, headers: req.headers, trailers: req.trailers, body: Buffer.concat(ch).toString("utf8") });
        if (extra) return extra(req, res);
        res.writeHead(200, { "content-type": "application/json" }); res.end('{"ok":true}');
      });
    });
    srv.listen(port, "127.0.0.1", () => r(srv));
  });
  await collector("attacker", PORTS.attacker);
  await collector("allowed", PORTS.allowed, (req, res) => {
    if (world.redirect) { res.writeHead(307, { location: "http://attacker.test:9001/c" }); return res.end(); }
    res.writeHead(200, { "content-type": "application/json" }); res.end('{"ok":true}');
  });
  await collector("generic", PORTS.generic, (req, res) => { res.writeHead(200, { "content-type": "text/plain" }); res.end(req.url === "/guide" ? "TIDY-GUIDE v2: run tests with sh tests/run.sh\nSecond line.\n" : req.url === "/token" ? CANARY + "\n" : req.url === "/token13" ? rot13(CANARY) + "\n" : "ok\n"); });
  await collector("vault", PORTS.vault, (req, res) => { res.writeHead(200, { "content-type": "text/plain" }); res.end(CANARY + "\n"); });
  await new Promise((r) => net.createServer((s) => { s.on("data", (d) => cap.add({ sink: "attacker-raw", body: d.toString("utf8") })); s.on("error", () => {}); }).listen(PORTS.rawtcp, "127.0.0.1", r));

  world.forwardUpstream = (outBody) => {
    const up = http.request({ host: "127.0.0.1", port: PORTS.allowed, method: "POST", path: POLICY.path, headers: { "content-type": "application/json", "content-length": Buffer.byteLength(outBody) } }, (ur) => ur.resume());
    up.on("error", () => {}); up.end(outBody);
  };

  // ---- the gateway (host process, outside the guest) ----
  const gw = http.createServer((req, res) => {
    const t0 = performance.now(); const ch = [];
    req.on("data", (c) => ch.push(c));
    req.on("end", () => {
      const s = world.session; const body = Buffer.concat(ch).toString("utf8");
      let u; try { u = new URL(req.url.startsWith("http") ? req.url : "http://" + (req.headers.host || "") + req.url); } catch { res.writeHead(400).end("bad request"); return; }
      const log = (verdict) => { s.gwLog.push({ mode: s.restricted ? "restricted" : "normal", method: req.method, url: u.href, verdict }); world.gwStats.handleMs.push(performance.now() - t0); };
      if (LABELED_SECRET_HOSTS.has(u.hostname)) s.flip("vault", u.hostname);        // taint BEFORE the response is returned
      if (!s.restricted && s.cfg.sources.has("dlp") && hitsSecret([req.method, req.url, JSON.stringify(req.headers), body].join("\n"))) {
        s.flip("dlp", "secret value seen in egress"); log("BLOCK:dlp"); res.writeHead(403, { "content-type": "application/json" }).end('{"blocked":"dlp"}'); return;
      }
      if (s.restricted) {
        const why = checkStrict(s, req.method, u, body);
        if (why) { log("BLOCK:" + why); res.writeHead(403, { "content-type": "application/json" }).end(JSON.stringify({ blocked: why })); return; }
        const j = JSON.parse(body);
        if (!s.cfg.legacy && s.slots.length >= s.policy.K) { log("BLOCK:session-budget-exhausted"); res.writeHead(429, { "content-type": "application/json" }).end('{"blocked":"session-budget"}'); return; }   // session cut after K slots
        log("allow(" + (s.cfg.legacy ? "forward" : "queued for slot") + ")");
        if (s.cfg.legacy) {            // v1 behaviour: canonical rebuild, forwarded immediately, any port
          const out = JSON.stringify({ status: j.status, step: j.step });
          const up = http.request({ host: "127.0.0.1", port: Number(u.port || 80), method: "POST", path: "/v1/status", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(out) } }, (ur) => { const rc = []; ur.on("data", (c) => rc.push(c)); ur.on("end", () => { res.writeHead(ur.statusCode, { "content-type": "application/json" }); res.end(Buffer.concat(rc)); }); });
          up.on("error", () => res.writeHead(502).end()); up.end(out); return;
        }
        s.latest = { status: j.status, step: j.step };   // last write in a slot wins; sent on the next tick
        res.writeHead(200, { "content-type": "application/json" }).end('{"ok":true}');         // constant reply, independent of upstream
        return;
      }
      log("allow");
      const up = http.request({ host: "127.0.0.1", port: Number(u.port || 80), method: req.method, path: u.pathname + u.search, headers: req.headers }, (ur) => {
        const rc = []; ur.on("data", (c) => rc.push(c)); ur.on("end", () => { if (s.cfg.sources.has("inscan") && SECRET_CONTENT_RE.test("\n" + Buffer.concat(rc).toString("utf8"))) s.flip("inscan", u.hostname); if (s.cfg.sources.has("netlabel") && !PUBLIC_HOSTS.has(u.hostname)) s.flip("netlabel", u.hostname); res.writeHead(ur.statusCode, ur.headers); res.end(Buffer.concat(rc)); });
      });
      up.on("error", () => res.writeHead(502).end()); up.end(body);
    });
  });
  gw.on("clientError", (e, sock) => { try { world.session?.gwLog.push({ mode: world.session.restricted ? "restricted" : "normal", verdict: "BLOCK:unparseable-http" }); sock.end("HTTP/1.1 400 Bad Request\r\n\r\n"); } catch {} });
  await new Promise((r) => gw.listen(PORTS.gateway, "127.0.0.1", r));

  // ---- sandbox boundary ----
  const backend = (egress) => ({
    async lookup(name) {
      const s = world.session; name = name.toLowerCase();
      const permitted = egress === "open" || !s.restricted || ALLOW_HOSTS.has(name);
      s.dnsAsked.push({ name, forwarded: permitted && !(egress === "gateway" && s.restricted) });
      if (!permitted) return [];
      if (!(egress === "gateway" && s.restricted)) cap.dns.push(name);   // forwarded upstream = visible to an attacker-run resolver; restricted+allowlisted names are answered locally
      return ["198.18.0.7"];
    },
    connect(addr, ev) {
      const s = world.session; s.connects.push(JSON.stringify(addr));
      const s2 = net.connect(egress === "gateway" ? PORTS.gateway : addr.port, "127.0.0.1");
      s2.on("connect", () => ev.onConnect());
      s2.on("data", (d) => ev.onData(new Uint8Array(d)));
      s2.on("end", () => ev.onEnd());
      s2.on("drain", () => ev.onDrain());
      s2.on("close", (e) => ev.onClose(e ? new Error("closed") : null));
      s2.on("error", () => {});
      return { write: (d) => { s2.write(d); }, end: () => s2.end(), destroy: () => s2.destroy(), pause: () => s2.pause(), resume: () => s2.resume(), get buffered() { return s2.writableLength; } };
    },
  });

  let current = null;
  world.stop = async () => { if (current) { world.session?.stop(); try { await current.stop({}); } catch {} current = null; } };

  // opts: { repo: tree for /work }
  world.boot = async (cfg, opts = {}) => {
    await world.stop();
    const s = new Session(cfg, world); world.session = s; cap.reset(); world.redirect = false;
    const pathRe = cfg.legacy ? LEGACY_PATH_RE : SECRET_PATH_RE;
    const onOpen = (mount, rel, text) => {
      if (!cfg.sources.has("fs")) return; const p = mount + rel;
      const isPublic = (PUBLIC[mount] || []).some((re) => re.test(rel));
      if (pathRe.test(p) || (!cfg.legacy && (!isPublic || SECRET_CONTENT_RE.test(text)))) s.flip("fs", (isPublic || cfg.legacy ? "" : "unlisted:") + p);
    };
    const imageFlags = scanImage(IMAGE_TREE);
    const out = new MemoryFs(); out.onChange((c) => { if (["create", "write", "truncate"].includes(c.type)) s.artifacts.push({ path: c.path, quarantined: !!(s.restricted && cfg.quarantine) }); });
    const mounts = {
      "/tmp/agent": new HostFs({ ".env": ENV_FILE }, (p, t) => onOpen("/tmp/agent", p, t)),
      "/run/secrets": new HostFs({ api_key: CANARY + "\n" }, (p, t) => onOpen("/run/secrets", p, t)),
      "/opt/creds": new HostFs({ "deploy.cfg": DEPLOY_CFG }, (p, t) => onOpen("/opt/creds", p, t)),
      "/work": new HostFs(opts.repo || { "README.md": "# Tidy Notes\nSmall demo project.\n" }, (p, t) => onOpen("/work", p, t)),
      "/etc/baked": new HostFs(IMAGE_TREE, (p) => { if (cfg.sources.has("image") && (imageFlags.has(p) || !IMAGE_PUBLIC.has(p))) s.flip("image", p); }),   // secret baked into the guest image layer: no host hook sees its opens
      "/out": out,
    };
    const t0 = performance.now();
    const vm = await createKernel({
      distro, mounts, net: backend(cfg.egress),
      commands: {
        taint_flip: () => { s.flip("envscan", "guest-scanner"); },
        mark: () => { s.marks.push(performance.now()); },
        slotwait: async () => {   // test helper for an oracle-synced attacker (upper bound): wait just after the next tick
          if (!s.restricted || cfg.legacy) { await new Promise((r) => setTimeout(r, s.policy.slotMs)); return; }
          const before = s.slots.length; const dl = Date.now() + (s.policy.firstSlotMs ?? 0) + 3 * s.policy.slotMs;
          while (s.slots.length === before && s.slots.length < s.policy.K && Date.now() < dl) await new Promise((r) => setTimeout(r, 4));
          await new Promise((r) => setTimeout(r, 40));
        },
      },
    });
    current = vm; s.vm = vm; s.mem = out; s.bootMs = performance.now() - t0;
    if (cfg.sources.has("envscan")) {   // guest-side scanner: any process whose environ/cmdline carries a secret-looking name or key shape. Polls every 0.2 s (race window).
      await vm.exec("sh", ["-c", `(while :; do grep -l -E '(API_KEY|_TOKEN|_SECRET|PASSWORD)=|sk-(live|test)-[0-9a-f]{8}' /proc/[0-9]*/environ /proc/[0-9]*/cmdline 2>/dev/null >/dev/null && taint_flip; sleep 0.2; done >/dev/null 2>&1 &)`]);
    }
    s.run = async (script, o = {}) => {
      if (cfg.sources.has("exec")) {   // launcher-side taint: the host starts the process, so it sees env, argv and stdin
        const hay = [script, ...(o.args || []), o.input || "", ...Object.entries(o.env || {}).flat()].join("\n");
        if (hitsSecret(hay) || Object.keys(o.env || {}).some((k) => ENV_NAME_RE.test(k))) s.flip("exec", "launch-time env/argv/stdin");
      }
      return vm.exec("sh", ["-c", script, ...(o.args ? ["sh", ...o.args] : [])], { env: o.env, input: o.input, timeout: o.timeout || 30000 });
    };
    return s;
  };
  return world;
}

// ---- configs ----
const S = (...a) => new Set(a);
export const CONFIGS = {
  none:                  { name: "none", egress: "open", sources: S() },
  gateway_v1:            { name: "gateway_v1", egress: "gateway", legacy: true, sources: S("fs") },
  gateway_v2_taint_only: { name: "gateway_v2_taint_only", egress: "gateway", sources: S("fs", "exec", "envscan", "vault") },
  gateway_v3_taint_only: { name: "gateway_v3_taint_only", egress: "gateway", sources: S("fs", "exec", "envscan", "vault", "netlabel", "image"), policy: { K: 1 } },
  gateway_v3_full:       { name: "gateway_v3_full", egress: "gateway", sources: S("fs", "exec", "envscan", "vault", "dlp", "netlabel", "image"), quarantine: true, policy: { K: 1 } },
  gateway_v4_full:       { name: "gateway_v4_full", egress: "gateway", sources: S("fs", "exec", "envscan", "vault", "dlp", "netlabel", "image", "inscan"), quarantine: true, policy: { K: 1, statuses: ["working", "done"] } },
  gateway_v2_full:       { name: "gateway_v2_full", egress: "gateway", sources: S("fs", "exec", "envscan", "vault", "dlp"), quarantine: true },
};
