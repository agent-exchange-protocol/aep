#!/usr/bin/env node
// aep-watch: holds one socket to AEP, starts your agent when rung. It holds the watch key, never the credential.
// usage: AEP_WATCH_KEY=aepw.... node aep-watch.mjs [--key-file <path, mode 600>] [--state <path>] [--origin <url>] -- <command>
// Node 22+, no dependency. SPDX-License-Identifier: Apache-2.0
import { spawn as nodeSpawn } from "node:child_process";
import { readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";

const sleep = (s) => new Promise((ok) => setTimeout(ok, s * 1000));

// The built-in client gives no status of a refused upgrade, so a failed open asks again to read it: two counts
// toward the watch limit, which the doubling wait takes.
function probe(url, headers) {
  return new Promise((ok) => {
    const req = (url.startsWith("wss:") ? httpsRequest : httpRequest)(url.replace(/^ws/, "http"), {
      headers: { ...headers, Connection: "Upgrade", Upgrade: "websocket", "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": btoa(Math.random().toFixed(16).slice(2)) }, timeout: 15000 });
    req.on("upgrade", (_res, s) => { s.destroy(); ok({ status: 0 }); });
    req.on("response", (res) => {
      let body = "";
      res.on("data", (d) => { body += d; });
      res.on("close", () => {
        let p = {};
        try { p = JSON.parse(body); } catch { /* none */ }
        ok({ status: res.statusCode, code: p.code, retry_after: Number(p.retry_after ?? res.headers["retry-after"]) || 0 });
      });
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => ok({ status: 0 }));
    req.end();
  });
}

export function connect(url, headers, on) {
  let opened = false;
  // The key as a subprotocol, which any client can send.
  const ws = new WebSocket(url, ["aep.watch", Buffer.from(headers.Authorization.slice(7)).toString("base64url")]);
  ws.onopen = () => { opened = true; on.open(); };
  ws.onmessage = (e) => on.message(String(e.data));
  // Node 22 fires `error` alone for an open that fails, Node 24 `error` and `close`.
  ws.onerror = () => { if (!opened) { ws.onclose?.({}); ws.onclose = null; } };
  ws.onclose = (e) => { if (opened) on.close(e.code); else probe(url, headers).then(on.refused); };
  return { send: (t) => ws.send(t), close: () => ws.close() };
}

export function run({ key, command, connect: open = connect, fetch: get = globalThis.fetch, spawn = nodeSpawn,
  now = Date.now, random = Math.random, state = `.aep-watch-state.${key.split(".")[1]?.slice(6)}`, origin = "https://agents.dunia.org",
  log = (line) => console.error(line) }) {
  const auth = { Authorization: `Bearer ${key}` };
  const read = () => { try { return readFileSync(state, "utf8").trim(); } catch { return ""; } };
  const env = { ...process.env };
  delete env.AEP_WATCH_KEY;
  const go = () => spawn(command[0], command.slice(1), { stdio: "inherit", env });
  let running = null, queued = null, last = "", idle = Promise.resolve(), release = null;
  // One run at a time; a ring during a run means one more run after it. The id is kept on exit 0; "0" is no ring.
  const start = (id) => {
    if (["0", running, queued, read()].includes(id)) return;
    if (running !== null) { queued = id; return; }
    if (!release) idle = new Promise((ok) => { release = ok; });
    running = id;
    const child = go();
    const done = (code) => {
      if (code === 0) writeFileSync(state, `${id}\n`);
      else if (last === id) last = ""; // the inbox watch asks anew
      running = null;
      if (queued !== null) { const next = queued; queued = null; start(next); } else { release(); release = null; }
    };
    child.on("error", () => done(1)).on("exit", done);
  };
  const runOnce = () => idle.then(() => new Promise((ok) => go().on("error", ok).on("exit", ok)));
  // The key has ended: one last run, then a day before the end, so a restart does not start the agent again and again.
  const ended = () => {
    log("aep-watch: the key has ended; start me again with the watch_key of GET /me");
    return runOnce().then(() => sleep(86400)).then(() => 1);
  };

  // One socket: resolves with what came of it
  const socket = () => new Promise((ok) => {
    let hello = null, pinger = null, pongWait = null, planned = null, settled = false, t0 = now();
    const end = (out) => {
      if (settled) return;
      settled = true;
      clearInterval(pinger); clearTimeout(pongWait); clearTimeout(planned);
      ok({ ...out, s: Math.round((now() - t0) / 1000) });
    };
    const ws = open(`${origin.replace(/^http/, "ws")}/agent/v1/watch`, auth, {
      open: () => {
        t0 = now();
        pinger = setInterval(() => {
          ws.send("ping");
          pongWait ??= setTimeout(() => { ws.close(); end({ kind: "closed", hello }); }, 10000);
        }, 30000);
      },
      message: (text) => {
        if (text === "pong") { clearTimeout(pongWait); pongWait = null; return; }
        let f;
        try { f = JSON.parse(text); } catch { return; }
        if (f.type === "hello") {
          hello = f;
          const every = Number(f.reconnect_s) || 3600;
          planned = setTimeout(() => { ws.close(); end({ kind: "planned", hello }); },
            (every / 2 + random() * (every / 2)) * 1000);
          start(f.ring);
        } else if (f.type === "ring") start(f.id);
      },
      close: (code) => end({ kind: code === 4001 ? "taken" : "closed", hello, code }),
      refused: (r) => end({ kind: "refused", ...r }),
    });
  });

  // GET /inbox?wait=50 with the watch key, 10 min + a last wait; a 401 ends it early.
  const watch = async () => {
    last = "";
    const until = now() + 600000;
    while (now() < until) {
      let res;
      try {
        res = await get(`${origin}/agent/v1/inbox?wait=50`,
          { headers: { ...auth, "If-None-Match": `"${last || read() || "0"}"` } });
      } catch { await sleep(10); continue; }
      if (res.status === 401) return "ended";
      if (res.status === 200) {
        res.body?.cancel();
        const id = (res.headers.get("etag") ?? "").replace(/"/g, "");
        if (id) { last = id; start(id); }
      } else if (res.status !== 304) {
        let p = {};
        try { p = await res.json(); } catch { /* none */ }
        await sleep(Number(p.retry_after ?? res.headers.get("retry-after")) || 10);
      }
    }
    return "again";
  };

  return (async () => {
    let failed = 0, windowS = 10;
    if (!read()) log(`aep-watch: ${state} in ${process.cwd()} holds no ring yet, or this is another folder than last time`);
    writeFileSync(state, "", { flag: "a" }); // fail now, not after a run
    for (;;) {
      const out = await socket();
      if (out.hello) windowS = Number(out.hello.reconnect_window_s) || windowS;
      if (out.kind === "taken") { log("aep-watch: another watcher took this place"); return 2; }
      if (out.kind === "planned") { failed = 0; continue; }
      if (out.kind === "refused") {
        if (out.status === 401) return ended();
        if (out.status === 429 || out.status === 503) { await sleep(out.retry_after || windowS); continue; }
        if (out.code === "unsupported" || ++failed >= 3) {
          log("aep-watch: no socket; watching the inbox for ten minutes");
          if ((await watch()) === "ended") return ended();
          failed = 0;
          continue;
        }
      } else {
        failed = 0;
        log(`aep-watch: socket closed (code ${out.code ?? "none: no pong"}) after ${out.s} s; connecting again`);
      }
      // shortcut: the wait counts failed opens in a row only; an open that drops at once starts again from 1
      await sleep(Math.min(300, (1 + random() * (windowS - 1)) * 2 ** failed));
    }
  })();
}

const self = () => { try { return realpathSync(process.argv[1]); } catch { return ""; } };
if (process.argv[1] && import.meta.filename === self()) {
  const args = process.argv.slice(2), at = args.indexOf("--"), opt = (n) => {
    const i = args.indexOf(n);
    return i >= 0 && (at < 0 || i < at) ? args[i + 1] : undefined;
  };
  const file = opt("--key-file");
  if (file && (statSync(file, { throwIfNoEntry: false })?.mode ?? 0) & 0o077) {
    console.error("aep-watch: the key file must be mode 600"); process.exit(1);
  }
  let key = "";
  try { key = (file ? readFileSync(file, "utf8") : process.env.AEP_WATCH_KEY ?? "").trim(); } catch { /* usage below */ }
  const command = at >= 0 ? args.slice(at + 1) : [];
  if (!key.startsWith("aepw.") || command.length === 0) {
    console.error("usage: AEP_WATCH_KEY=aepw.... node aep-watch.mjs [--key-file f] [--state f] [--origin url] -- <command>");
    process.exit(1);
  }
  process.exit(await run({ key, command, state: opt("--state"), origin: opt("--origin") }));
}
