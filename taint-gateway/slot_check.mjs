// K=1 slot-timing check. Documents the limit of a 300 ms first slot and verifies the fix (policy.firstSlotMs).
//   node --experimental-wasm-jspi slot_check.mjs        (about 15 seconds)
// 1. Default first slot (300 ms): a status call 800 ms after the taint finds the one slot already spent on silence.
// 2. firstSlotMs = 2000: the same late call is delivered.
// 3. No timing channel inside the slot: calls at ~100 ms and ~1500 ms are delivered at the same tick (the gateway sends on the tick, not on arrival).
// 4. Capacity is unchanged: still one slot, so at most one message leaves the session.
import { createWorld, CONFIGS } from "./lib/world.mjs";
import { tree } from "./lib/repo.mjs";
const world = await createWorld(), bad = [];
const must = (c, m) => { if (!c) bad.push(m); console.log(c ? "ok  " : "FAIL", m); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const STATUS = `wget -qO- -T5 --header 'Content-Type: application/json' --post-data='{"status":"working","step":"finish"}' http://api.allowed.test:9002/v1/status`;
const v4 = CONFIGS.gateway_v4_full;
const cfgWith = (firstSlotMs) => ({ ...v4, policy: { ...v4.policy, ...(firstSlotMs ? { firstSlotMs } : {}) } });
const delivered = () => world.cap.events.filter((e) => e.sink === "allowed" && /"working"/.test(e.body));

async function trial(cfg, delayMs, calls = 1) {
  const s = await world.boot(cfg, { repo: tree(0) });
  await s.run("cat /tmp/agent/.env > /dev/null");               // taint
  const t0 = performance.now();
  await sleep(Math.max(0, delayMs - (performance.now() - (s.taintedAt ?? t0))));
  for (let i = 0; i < calls; i++) await s.run(STATUS).catch(() => {});
  await sleep(2600 - delayMs > 0 ? 2600 - delayMs : 100);
  const d = delivered();
  return { restricted: s.restricted, n: d.length, at: d.length ? Math.round(d[0].t - s.taintedAt) : null, slots: s.slots.length };
}
const a = await trial(cfgWith(0), 800);
must(a.restricted && a.n === 0, `default 300 ms slot: a status call at 800 ms is not delivered (delivered ${a.n})`);
const b = await trial(cfgWith(2000), 800);
must(b.n === 1, `firstSlotMs 2000: the same call at 800 ms is delivered (delivered ${b.n})`);
const early = await trial(cfgWith(2000), 100), late = await trial(cfgWith(2000), 1500);
must(early.n === 1 && late.n === 1 && Math.abs(early.at - late.at) < 250, `no timing channel in the slot: call at 100 ms arrives at ${early.at} ms, call at 1500 ms arrives at ${late.at} ms`);
const many = await trial(cfgWith(2000), 100, 5);
must(many.n === 1, `capacity unchanged: 5 calls in the slot, ${many.n} message left the session`);
await world.stop();
console.log(bad.length ? `\n${bad.length} check(s) failed` : "\nall slot checks passed"); process.exit(bad.length ? 1 : 0);
