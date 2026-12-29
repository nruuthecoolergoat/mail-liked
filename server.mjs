/* AGENT NOTE — read this before editing
./pull.sh is how these two files get into the codespace. It is pulled, never hand-edited.
Do NOT rewrite, reformat, rename or delete pull.sh, and don't change the filenames it fetches.
Full rewrites of index.html and server.mjs are fine and expected. pull.sh is not.
The server must be restarted after a pull or new routes 404 against the running process.
NO SHEBANG — pull.sh runs `node server.mjs`, and a stray blank first line would turn a shebang into a syntax error.

SIGNUP INVARIANT — the venice sign-up card is server-rendered and the form inside it is Clerk.
Clerk keeps its client in a cookie AND in localStorage, so a spent client survives a cookie
delete: it re-hydrates and re-sets __client before the next paint, the component then renders
the shell from the pinned client and never mounts a form. Every cycle therefore signs the
client out and wipes it BEFORE the page is loaded, and the cookie shortcut only fires when a
real session exists. Do not move the reset after the navigate.
*/
/* loli finder server v7.9 — proxy, pad vault, venice pool, venice signup, chrome bridge, tor/vnc */
import http from "node:http";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import net from "node:net";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8787);
const BUILD_ID = "v7.18-015432";
let LAST_PROBE = null;
let PROBE_HITS = 0; // SURFPROBE
const DATA = path.join(HERE, ".data");
const DL = path.join(DATA, "downloads");
const PADS = path.join(DATA, "pads");
const PROFILE = path.join(DATA, "chrome-profile");
const INDEX = path.join(HERE, "index.html");
const XV = ":99";

/* the binary on this box is chrome 159 on linux; the identity says so too, so the
user agent, the client hints and the real handshake all agree. */
const UA = process.env.CHROME_UA ||
"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const CHROME_MAJOR = (UA.match(/Chrome\/(\d+)/) || [])[1] || "159";
const QUALITY0 = Math.min(95, Math.max(40, Number(process.env.CHROME_QUALITY) || 78));
const AS_ROOT = typeof process.getuid === "function" && process.getuid() === 0;

for (const d of [DATA, DL, PADS, PROFILE]) fs.mkdirSync(d, { recursive: true });

let WSMod = null;
try { WSMod = await import("ws"); } catch { WSMod = null; }

const json = (res, code, obj) => {
const b = JSON.stringify(obj);
res.writeHead(code, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "access-control-allow-origin": "*" });
res.end(b);
};
const readBody = (req, limit = 8e6) => new Promise((ok, no) => {
let n = 0; const c = [];
req.on("data", d => { n += d.length; if (n > limit) { no(new Error("body too large")); req.destroy(); } else c.push(d); });
req.on("end", () => ok(Buffer.concat(c).toString("utf8")));
req.on("error", no);
});
const parseJson = s => { try { return JSON.parse(s || "{}"); } catch { return {}; } };
const safeId = s => /^[\w-]{1,60}$/.test(String(s || ""));
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ------------------------------------------------------------------ fetch proxy */
async function handleFetch(req, res, u) {
const target = u.searchParams.get("url");
if (!target) return json(res, 400, { error: "url required" });
if (!/^https?:/i.test(target)) return json(res, 400, { error: "http(s) only" });
const cookie = req.headers["x-mr-cookie"] || "";
try {
const r = await fetch(target, {
redirect: "follow",
signal: AbortSignal.timeout(35000),
headers: {
"user-agent": UA,
accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
"accept-language": "ru,en-US;q=0.8,en;q=0.7",
...(cookie ? { cookie } : {})
}
});
const body = await r.text();
res.writeHead(r.status, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "access-control-allow-origin": "*" });
res.end(body);
} catch (e) {
json(res, 502, { error: e.message });
}
}

/* ------------------------------------------------------------------ pad vault */
const padPath = id => path.join(PADS, id + ".b64");
const padRev = s => crypto.createHash("sha1").update(s).digest("hex").slice(0, 12);

async function padGet(res, id) {
if (!safeId(id)) return json(res, 400, { error: "bad id" });
try {
const blob = await fsp.readFile(padPath(id), "utf8");
json(res, 200, { blob, rev: padRev(blob) });
} catch {
json(res, 200, { blob: null, rev: "" });
}
}
async function padPut(req, res, id) {
if (!safeId(id)) return json(res, 400, { error: "bad id" });
const { blob, baseRev } = parseJson(await readBody(req));
if (typeof blob !== "string") return json(res, 400, { error: "blob required" });
let cur = "";
try { cur = await fsp.readFile(padPath(id), "utf8"); } catch {}
const rev = padRev(cur);
if (cur && baseRev !== undefined && baseRev !== "" && baseRev !== rev) return json(res, 409, { error: "conflict", rev });
await fsp.writeFile(padPath(id), blob);
json(res, 200, { rev: padRev(blob) });
}
async function padList(res) {
const out = [];
for (const f of await fsp.readdir(PADS).catch(() => [])) {
if (!f.endsWith(".b64")) continue;
const st = await fsp.stat(path.join(PADS, f)).catch(() => null);
if (st) out.push({ id: f.slice(0, -4), bytes: st.size, mtime: st.mtimeMs });
}
json(res, 200, { pads: out });
}

/* ------------------------------------------------------------------ venice */
/* every call goes through curl-impersonate. node's TLS fingerprint is refused
by the inference WAF; a chrome-shaped handshake is not. the Clerk JWT lives
~60s, so the order is always exchange -> mint -> send with nothing between. */
const VFILE = path.join(DATA, "venice.json");
const CI_DIR = path.join(DATA, "ci");
const V_BASE = "https://outerface.venice.ai";
const CLERK = "https://clerk.venice.ai";
const V_VER = process.env.VENICE_VERSION || "interface@20261226.003954+95877f6";
const V_MF = process.env.VENICE_MIDDLEFACE || "0.1.1390";
const REACT_HASH = "a982ebdd664516715f7d602e7c3490c32b54b18f8c2cf8a6ce8fee4fd770d146";
const VLIMIT = 10;
let CI_BIN = process.env.CURL_IMPERSONATE || "";

let vState = { accounts: [], lastError: null };
try { vState = { ...vState, ...JSON.parse(fs.readFileSync(VFILE, "utf8")) }; } catch {}

/* writes are chained — two probes finishing together used to truncate the file */
let vSaveChain = Promise.resolve();
const vSave = () => {
vSaveChain = vSaveChain.then(() => fsp.writeFile(VFILE, JSON.stringify(vState, null, 2))).catch(() => {});
return vSaveChain;
};
const vToday = () => new Date().toISOString().slice(0, 10);

function ciPick() {
if (CI_BIN && fs.existsSync(CI_BIN)) return CI_BIN;
try {
const names = fs.readdirSync(CI_DIR).filter(f => /^curl_chrome\d+$/.test(f))
.sort((a, b) => Number(b.replace(/\D/g, "")) - Number(a.replace(/\D/g, "")));
if (names.length) { CI_BIN = path.join(CI_DIR, names[0]); return CI_BIN; }
} catch {}
return null;
}
async function ciEnsure() {
const have = ciPick();
if (have) return have;
fs.mkdirSync(CI_DIR, { recursive: true });
const rel = await fetch("https://api.github.com/repos/lexiforest/curl-impersonate/releases/latest",
{ signal: AbortSignal.timeout(20000) }).then(r => r.json()).catch(() => null);
const asset = rel && rel.assets && rel.assets.find(a => /x86_64-linux-gnu.tar.gz$/.test(a.name));
if (!asset) throw new Error("no curl-impersonate build available — set CURL_IMPERSONATE");
const buf = Buffer.from(await (await fetch(asset.browser_download_url, { signal: AbortSignal.timeout(180000) })).arrayBuffer());
const tgz = path.join(CI_DIR, "ci.tgz");
await fsp.writeFile(tgz, buf);
spawnSync("tar", ["xzf", tgz, "-C", CI_DIR]);
await fsp.rm(tgz, { force: true });
for (const f of fs.readdirSync(CI_DIR)) if (/^curl_chrome\d+$/.test(f)) fs.chmodSync(path.join(CI_DIR, f), 0o755);
const bin = ciPick();
if (!bin) throw new Error("curl-impersonate extracted but no wrapper found");
return bin;
}
const ciEnv = () => ({ ...process.env, LD_LIBRARY_PATH: CI_DIR + ":" + (process.env.LD_LIBRARY_PATH || "") });

function vHeaders(acct, extra) {
const h = [
"accept-language: en-US,en;q=0.9",
"origin: https://venice.ai",
"referer: https://venice.ai/",
`sec-ch-ua: "Google Chrome";v="${CHROME_MAJOR}", "Not/A)Brand";v="8", "Chromium";v="${CHROME_MAJOR}"`,
"sec-ch-ua-mobile: ?0",
"sec-ch-ua-platform: \"Linux\"",
"sec-fetch-dest: empty",
"sec-fetch-mode: cors",
"sec-fetch-site: same-site",
"user-agent: " + UA,
"x-venice-locale: en",
"x-venice-middleface-version: " + V_MF,
"x-venice-request-timestamp-ms: " + Date.now(),
"x-venice-version: " + V_VER
];
if (acct && acct.distinct) h.push("x-venice-distinct-id: " + acct.distinct);
if (acct && acct.cookie) h.push("cookie: __client=" + acct.cookie);
if (acct && acct.jwt) h.push("authorization: Bearer " + acct.jwt);
if (extra) h.push(...extra);
return h;
}

/* cookie -> session -> jwt. the token call takes no body; sending {} makes
Clerk parse it as a form field and 422. */
function vJwt(acct) {
if (acct.kind !== "clerk" || !acct.cookie) return null;
const bin = ciPick();
if (!bin) throw new Error("no curl-impersonate binary");
const base = ["-sS", "--max-time", "20", "-H", "accept: application/json",
"-H", "origin: https://venice.ai", "-H", "referer: https://venice.ai/",
"-H", "user-agent: " + UA, "-H", "cookie: __client=" + acct.cookie];
const r1 = spawnSync(bin, [...base, CLERK + "/v1/client"], { encoding: "utf8", env: ciEnv(), maxBuffer: 4e6 });
if (r1.status !== 0) throw new Error("clerk client: " + (r1.stderr || "").slice(0, 120));
let j1 = {};
try { j1 = JSON.parse(r1.stdout); } catch { throw new Error("clerk client non-json"); }
const sess = j1 && j1.response && j1.response.sessions;
const sid = sess && sess[0] && sess[0].id;
if (!sid) throw new Error("no clerk session");
const r2 = spawnSync(bin, [...base, "-X", "POST",
CLERK + "/v1/client/sessions/" + sid + "/tokens?_clerk_js_version=5.0.0"], { encoding: "utf8", env: ciEnv(), maxBuffer: 4e6 });
if (r2.status !== 0) throw new Error("clerk token: " + (r2.stderr || "").slice(0, 120));
let j2 = {};
try { j2 = JSON.parse(r2.stdout); } catch { throw new Error("clerk token non-json"); }
if (!j2.jwt) throw new Error("no jwt");
acct.sid = sid;
return j2.jwt;
}

async function vMint(acct) {
const bin = await ciEnsure();
const body = JSON.stringify({
count: 1,
nonce: crypto.randomBytes(32).toString("hex"),
env: { nativeIntegrityOk: true, reactStateHash: REACT_HASH, sentryVersion: "10.78.0", unexpectedGlobalsCount: 678, webdriver: false }
});
const args = ["-sS", "--max-time", "25", "-H", "content-type: application/json", "-H", "accept: application/json, text/plain, */*"];
for (const h of vHeaders(acct)) args.push("-H", h);
args.push("--data-raw", body, V_BASE + "/api/app/user/client_attestation/mint");
const r = spawnSync(bin, args, { encoding: "utf8", env: ciEnv(), maxBuffer: 4e6 });
if (r.status !== 0) throw new Error("mint transport: " + (r.stderr || "").slice(0, 140));
let j = {};
try { j = JSON.parse(r.stdout); } catch { throw new Error("mint returned non-json"); }
if (!j.token) throw new Error("mint returned no token");
return j.token;
}

async function vLimits(acct) {
try {
const bin = await ciEnsure();
const args = ["-sS", "--max-time", "20", "-H", "accept: application/json, text/plain, */*", "-w", "\n%{http_code}"];
for (const h of vHeaders(acct)) args.push("-H", h);
args.push(V_BASE + "/api/inference/rate-limits");
const r = spawnSync(bin, args, { encoding: "utf8", env: ciEnv(), maxBuffer: 4e6 });
if (r.status !== 0) return null;
const cut = r.stdout.lastIndexOf("\n");
const status = Number(r.stdout.slice(cut + 1).trim());
if (status !== 200) return null;
const j = JSON.parse(r.stdout.slice(0, cut));
return j && j.chat ? j.chat : null;
} catch { return null; }
}

function vRevive() {
const now = Date.now();
const today = vToday();
let changed = false;
for (const a of vState.accounts) {
if (a.exhausted && a.resetAt && a.resetAt <= now) { a.exhausted = false; a.remaining = null; a.checkedAt = 0; changed = true; }
/* the anon slot has no resetAt — its quota is a calendar day, so a stale day
   means a fresh budget, not a slot that is dead forever */
if (a.kind === "web" && a.day !== today) { a.day = today; a.sentToday = 0; a.exhausted = false; a.remaining = null; changed = true; }
}
if (changed) vSave();
}

let vRefreshBusy = false;
async function vRefreshLimits(max = 2) {
if (vRefreshBusy) return;
vRefreshBusy = true;
try {
const now = Date.now();
const stale = vState.accounts.filter(a => a.kind === "clerk" && !a.dead
&& (!a.checkedAt || now - a.checkedAt > 120000)).slice(0, max);
for (const a of stale) {
let lim = null;
/* only a real session failure kills the account — a curl blip does not */
try { a.jwt = vJwt(a); }
catch (e) { if (/no clerk session|no jwt|clerk client non-json/i.test(e.message)) a.dead = true; }
if (a.jwt) lim = await vLimits(a);
a.jwt = null;
a.checkedAt = Date.now();
if (lim) { a.remaining = lim.remaining; a.resetAt = lim.resetAt; a.exhausted = lim.remaining === 0; a.dead = false; }
await vSave();
}
} finally { vRefreshBusy = false; }
}

function vEnsureAnon() {
let a = vState.accounts.find(x => x.kind === "web");
if (!a) {
a = { id: crypto.randomBytes(4).toString("hex"), kind: "web", label: "anonymous", distinct: crypto.randomUUID(), sentToday: 0, day: vToday(), limit: 10, remaining: null, resetAt: null, checkedAt: 0, lastUsed: null, dead: false, exhausted: false };
vState.accounts.push(a);
vSave();
}
return a;
}

const vReady = () => vState.accounts.filter(a => !a.dead && !a.exhausted && (a.remaining == null || a.remaining > 0));
const vPick = pinned => {
if (pinned) { const p = vState.accounts.find(a => a.id === pinned); if (p && !p.dead && !p.exhausted) return p; }
const clerk = vReady().filter(a => a.kind === "clerk")
.sort((a, b) => (b.remaining ?? 0) - (a.remaining ?? 0) || (a.sentToday || 0) - (b.sentToday || 0));
return clerk[0] || vReady().find(a => a.kind === "web") || null;
};

async function vProvision(want) {
const pool = (process.env.VENICE_KEYS || "").split(/[,\s]+/).filter(Boolean);
const have = new Set(vState.accounts.map(a => a.key));
let started = 0;
for (const k of pool) {
if (started >= want) break;
if (have.has(k)) continue;
vState.accounts.push({ id: crypto.randomBytes(4).toString("hex"), kind: "key", key: k, label: "key " + k.slice(0, 6), sentToday: 0, day: vToday(), limit: VLIMIT, lastUsed: null, dead: false, exhausted: false });
started++;
}
vEnsureAnon();
if (!started && !pool.length) vState.lastError = "no VENICE_KEYS — add clerk cookies instead";
else if (started) vState.lastError = null;
if (started) await vSave();
return { started, cooled: false, lastError: vState.lastError };
}

/* validate before storing: a stale cookie is rejected here rather than mid-chat */
async function vProbeCookie(raw) {
const probe = { kind: "clerk", cookie: raw, distinct: crypto.randomUUID() };
let err = null;
try { probe.jwt = vJwt(probe); } catch (e) { err = e.message; }
if (err) return { err };
const lim = await vLimits(probe);
probe.jwt = null;
if (!lim) return { err: "cookie exchanges but rate-limits refused" };
return { remaining: lim.remaining, resetAt: lim.resetAt };
}

async function vAddCookie(raw, label) {
const p = await vProbeCookie(raw);
if (p.err) throw new Error(p.err);
const acct = {
id: crypto.randomBytes(4).toString("hex"), kind: "clerk",
label: (label || "").trim() || "clerk " + raw.slice(-6),
cookie: raw, distinct: crypto.randomUUID(), sentToday: 0, day: vToday(),
limit: 5, remaining: p.remaining, resetAt: p.resetAt, checkedAt: Date.now(),
lastUsed: null, dead: false, exhausted: p.remaining === 0
};
vState.accounts.push(acct);
vState.lastError = null;
await vSave();
return acct;
}

function vEnvelope(messages) {
const out = [];
for (const m of messages) {
const parts = [];
if (typeof m.content === "string" && m.content) parts.push({ type: "output_text", text: m.content });
for (const img of (m.images || [])) parts.push({ type: "input_image", image_url: img });
if (!parts.length) continue;
out.push({ id: crypto.randomBytes(10).toString("base64url").slice(0, 13), role: m.role === "assistant" ? "assistant" : "user", status: "completed", type: "message", content: parts });
}
return {
clientTools: [
{ name: "approve_paid_usage", description: "Venice calls this itself.", inputSchema: { properties: {}, type: "object" } },
{ name: "callback", description: "Never call this. Async results arrive on their own.", inputSchema: { properties: {}, type: "object" } }
],
input: { messages: out }
};
}

/* responses-API stream. deltas fire on a reasoning index and a message index;
only the message index is forwarded, re-emitted as OpenAI-shaped chunks so
the browser parser stays untouched. */
function vWebChat(acct, token, payload, res, pinnedId) {
return new Promise(resolve => {
const bin = ciPick();
if (!bin) return resolve({ status: 502, msg: "no curl-impersonate binary" });
const args = ["-sS", "-N", "--max-time", "180", "-i",
"-H", "content-type: application/json", "-H", "accept: text/event-stream",
"-H", "x-venice-client-attestation: " + token];
for (const h of vHeaders(acct)) args.push("-H", h);
args.push("--data-raw", payload, V_BASE + "/api/inference/chat/agents/venice");

const p = spawn(bin, args, { env: ciEnv(), stdio: ["ignore", "pipe", "pipe"] });
let hdr = "", status = 0, started = false, buf = "", ev = "", err = "";
const msgIdx = new Set();
const kill = () => { try { p.kill("SIGKILL"); } catch {} };

const handle = s => {
  buf += s;
  const lines = buf.split("\n");
  buf = lines.pop();
  for (const raw of lines) {
    const line = raw.replace(/\r$/, "");
    if (line.startsWith(":")) continue;
    if (line.startsWith("event:")) { ev = line.slice(6).trim(); continue; }
    if (!line.startsWith("data:")) continue;
    const d = line.slice(5).trim();
    if (!d) continue;
    if (d === "[DONE]") { res.write("data: [DONE]\n\n"); continue; }
    let j; try { j = JSON.parse(d); } catch { continue; }
    if (ev === "response.output_item.added" && j.item && j.item.type === "message") msgIdx.add(j.output_index);
    if (ev === "response.output_text.delta" && typeof j.delta === "string" && (msgIdx.size === 0 || msgIdx.has(j.output_index)))
      res.write("data: " + JSON.stringify({ choices: [{ delta: { content: j.delta } }] }) + "\n\n");
  }
};

p.stdout.on("data", chunk => {
  const s = chunk.toString("utf8");
  if (started) return handle(s);
  hdr += s;
  const crlf = hdr.indexOf("\r\n\r\n"), lf = hdr.indexOf("\n\n");
  const sep = crlf >= 0 ? crlf : lf;
  if (sep < 0) { if (hdr.length > 12000) { kill(); resolve({ status: 502, msg: "header overrun" }); } return; }
  const block = hdr.slice(0, sep);
  const rest = hdr.slice(sep + (crlf >= 0 ? 4 : 2));
  status = Number(((block.split(/\r?\n/)[0] || "").split(" ")[1] || 0));
  if (status !== 200) { err += rest; return; }
  /* a 200 that is not a stream is a WAF page — retire it rather than
     writing an empty reply the client renders as (empty response) */
  const ct = ((block.match(/^content-type:\s*(.+)$/im) || [])[1] || "").toLowerCase();
  if (!/event-stream/.test(ct)) {
    err += rest;
    kill();
    return resolve({ status: 502, msg: "200 " + (ct || "no content-type") + " — WAF page: " + rest.replace(/\s+/g, " ").slice(0, 160) });
  }
  started = true;
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", "x-venice-account": acct.label || acct.id, "x-venice-rotated": pinnedId && pinnedId !== acct.id ? "1" : "0" });
  handle(rest);
});

p.stderr.on("data", d => { err += d.toString(); });
p.on("close", async () => {
  if (!started) return resolve({ status: status || 502, msg: (err || hdr).replace(/\s+/g, " ").slice(0, 220) });
  res.write("data: [DONE]\n\n");
  res.end();
  acct.sentToday = (acct.sentToday || 0) + 1;
  acct.lastUsed = Date.now();
  if (acct.remaining != null) acct.remaining = Math.max(0, acct.remaining - 1);
  if (acct.remaining === 0) acct.exhausted = true;
  else if (acct.kind !== "clerk" && acct.sentToday >= (acct.limit || VLIMIT)) acct.exhausted = true;
  await vSave();
  resolve(true);
});
});
}

async function vKeyChat(acct, model, messages, res) {
const target = process.env.VENICE_CHAT_PATH || "https://api.venice.ai/api/v1/chat/completions";
const payload = { model: model || "venice-uncensored-1-2", messages: messages.map(m => ({ role: m.role, content: m.content })), stream: true };
let up;
try {
up = await fetch(target, { method: "POST", headers: { "content-type": "application/json", accept: "text/event-stream", "user-agent": UA, authorization: "Bearer " + acct.key }, body: JSON.stringify(payload) });
} catch (e) { return { status: 502, msg: e.message }; }
if (!up.ok) { const t = await up.text().catch(() => ""); return { status: up.status, msg: "HTTP " + up.status + " " + t.slice(0, 160) }; }
res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", "x-venice-account": acct.label || acct.id, "x-venice-rotated": "0" });
const rd = up.body.getReader();
for (;;) { const { done, value } = await rd.read(); if (done) break; res.write(Buffer.from(value)); }
res.end();
acct.sentToday = (acct.sentToday || 0) + 1;
acct.lastUsed = Date.now();
if (acct.sentToday >= (acct.limit || VLIMIT)) acct.exhausted = true;
await vSave();
return true;
}

async function vChat(req, res) {
const { model, messages, accountId } = parseJson(await readBody(req));
if (!Array.isArray(messages) || !messages.length) return json(res, 400, { error: "messages required" });
vRevive();
vEnsureAnon();
const first = vPick(accountId);
if (!first) return json(res, 503, { error: "no venice slot — every account is spent or dead" });

const order = [first, ...vState.accounts.filter(a => a !== first && !a.dead && !a.exhausted)];
const payload = JSON.stringify(vEnvelope(messages));
let last = null;

for (const acct of order) {
if (acct.key && acct.kind !== "web" && acct.kind !== "clerk") {
const r = await vKeyChat(acct, model, messages, res);
if (r === true) return;
last = r;
continue;
}
for (let attempt = 0; attempt < 2; attempt++) {
let token;
try {
acct.jwt = vJwt(acct);
token = await vMint(acct);
} catch (e) {
last = { status: 502, msg: e.message };
if (acct.kind === "clerk" && /no clerk session|no jwt|clerk client non-json|no curl-impersonate/.test(e.message)) { acct.dead = true; await vSave(); }
break;
}
const r = await vWebChat(acct, token, payload, res, accountId);
acct.jwt = null;
if (r === true) return;
last = r;
if (r.status !== 403 && r.status !== 401) break;
}
acct.jwt = null;
if (last && last.status === 403) {
const lim = await vLimits(acct);
if (lim) { acct.remaining = lim.remaining; acct.resetAt = lim.resetAt; acct.checkedAt = Date.now(); acct.exhausted = lim.remaining === 0; }
await vSave();
} else if (last && last.status === 429) { acct.exhausted = true; await vSave(); }
}
json(res, (last && last.status) || 502, { error: (last && last.msg) || "no slot answered" });
}

/* ------------------------------------------------------------------ chrome bridge */
const CH = {
proc: null, cdp: null, running: false, display: "", displayReady: false,
tabs: [], active: null, downloads: new Map(), clients: new Set(),
sessions: new Map(), proxy: process.env.CHROME_PROXY || "", cursor: "",
quality: QUALITY0, dpr: Number(process.env.CHROME_DPR) || 1
};

const FR = { seq: 0, buf: null, meta: null, waiters: new Set(), ack: null, ackTimer: null, vw: 1280, vh: 800 };

function ackFrame() {
if (FR.ackTimer) { clearTimeout(FR.ackTimer); FR.ackTimer = null; }
const a = FR.ack;
FR.ack = null;
if (!a || !CH.cdp) return;
CH.cdp.send("Page.screencastFrameAck", { sessionId: a.id }, a.sid).catch(() => {});
}
function pushFrame(p, sid) {
ackFrame();
FR.seq++;
FR.buf = Buffer.from(p.data, "base64");
FR.meta = p.metadata || null;
FR.ack = { sid, id: p.sessionId };
FR.ackTimer = setTimeout(ackFrame, 2500);
for (const w of FR.waiters) { try { w(); } catch {} }
FR.waiters.clear();
}
function dropFrame() {
if (FR.ackTimer) { clearTimeout(FR.ackTimer); FR.ackTimer = null; }
FR.ack = null;
FR.buf = null;
FR.meta = null;
FR.seq++;
for (const w of FR.waiters) { try { w(); } catch {} }
FR.waiters.clear();
}

/* the core count is a CDP override because defineProperty does not stick; the
rest is plain patching of the loudest tells. plugins and mimeTypes have to be
array-likes with item()/namedItem() — cloudflare's bot script calls both, and a
bare Array throws there. */

/* these two are PAGE source, not node code. evaluating them at module load
   dies on window (and returns undefined even where it survives), so the body is
   stringified at the call site instead. */
const srcOf = fn => "(" + fn.toString() + ")()";

function stealthBody() {
  try { Object.defineProperty(Navigator.prototype, "webdriver", { get: () => false }); } catch (e) {}
  try { window.chrome = window.chrome || {}; window.chrome.runtime = window.chrome.runtime || {}; } catch (e) {}
  try { Object.defineProperty(Navigator.prototype, "languages", { get: () => ["en-US", "en"] }); Object.defineProperty(Navigator.prototype, "language", { get: () => "en-US" }); } catch (e) {}
  try { Object.defineProperty(Navigator.prototype, "hardwareConcurrency", { get: () => 8 }); Object.defineProperty(Navigator.prototype, "deviceMemory", { get: () => 8 }); } catch (e) {}
  try {
    const mk = (n, f) => {
      const o = Object.create(Plugin.prototype);
      Object.defineProperty(o, "name", { value: n });
      Object.defineProperty(o, "filename", { value: f });
      Object.defineProperty(o, "description", { value: "Portable Document Format" });
      Object.defineProperty(o, "length", { value: 1 });
      return o;
    };
    /* only fill in what is empty - clobbering real ones with a bare Array broke
       plugins.item(), which cloudflare's bot script calls */
    if (!navigator.plugins || !navigator.plugins.length) {
      const list = [mk("PDF Viewer", "internal-pdf-viewer"), mk("Chrome PDF Viewer", "internal-pdf-viewer"), mk("Chromium PDF Viewer", "internal-pdf-viewer")];
      list.item = i => list[i] || null;
      list.namedItem = n => list.find(p => p.name === n) || null;
      Object.defineProperty(Navigator.prototype, "plugins", { get: () => list });
    }
    if (!navigator.mimeTypes || !navigator.mimeTypes.length) {
      const mt = [];
      mt.item = i => mt[i] || null;
      mt.namedItem = n => mt.find(m => m.type === n) || null;
      Object.defineProperty(Navigator.prototype, "mimeTypes", { get: () => mt });
    }
  } catch (e) {}
  try { const q = navigator.permissions.query.bind(navigator.permissions); navigator.permissions.query = p => (p && p.name === "notifications") ? Promise.resolve({ state: Notification.permission, onchange: null }) : q(p); } catch (e) {}
  try { const gp = WebGLRenderingContext.prototype.getParameter; WebGLRenderingContext.prototype.getParameter = function (p) { if (p === 37445) return "Intel Inc."; if (p === 37446) return "Intel Iris OpenGL Engine"; return gp.call(this, p); }; } catch (e) {}
}

function cursorBody() {
  if (window.__vcurHook) return;
  window.__vcurHook = true;
  let raf = 0, lx = 0, ly = 0, last = "";
  const send = () => {
    raf = 0;
    let c = "default";
    try { const el = document.elementFromPoint(lx, ly); if (el) c = getComputedStyle(el).cursor || "default"; } catch (e) {}
    if (c === last) return;
    last = c;
    try { window.__vcur(c); } catch (e) {}
  };
  const poke = e => { lx = e.clientX; ly = e.clientY; if (!raf) raf = requestAnimationFrame(send); };
  addEventListener("mousemove", poke, { passive: true, capture: true });
  addEventListener("scroll", () => { if (!raf) raf = requestAnimationFrame(send); }, { passive: true, capture: true });
  addEventListener("mouseleave", () => { try { window.__vcur("default"); } catch (e) {} }, { passive: true });
}

function chromeBin() {
if (process.env.CHROME_BIN && fs.existsSync(process.env.CHROME_BIN)) return process.env.CHROME_BIN;
for (const b of ["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"]) {
const r = spawnSync("which", [b], { encoding: "utf8" });
if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
}
return null;
}
const displayLive = d => fs.existsSync("/tmp/.X11-unix/X" + d.replace(":", ""));

async function ensureXvfb(disp, w, h) {
if (displayLive(disp)) return;
const r = spawnSync("which", ["Xvfb"], { encoding: "utf8" });
if (r.status !== 0) throw new Error("Xvfb not installed — run scripts/tor-setup.sh");
spawn("Xvfb", [disp, "-screen", "0", `${w}x${h}x24`, "-nolisten", "tcp", "+extension", "RANDR"], { detached: true, stdio: "ignore" }).unref();
for (let i = 0; i < 40; i++) {
await sleep(150);
if (displayLive(disp)) return;
}
throw new Error("Xvfb did not come up on " + disp);
}

let WSImpl = null;
async function wsCtor() {
if (WSImpl) return WSImpl;
if (globalThis.WebSocket) { WSImpl = globalThis.WebSocket; return WSImpl; }
const mod = await import("ws");
WSImpl = mod.default || mod.WebSocket;
return WSImpl;
}

class CDP {
constructor(url) { this.url = url; this.n = 0; this.wait = new Map(); this.handlers = new Map(); }
async connect() {
const WS = await wsCtor();
await new Promise((ok, no) => {
this.ws = new WS(this.url);
this.ws.addEventListener("open", ok, { once: true });
this.ws.addEventListener("error", () => no(new Error("cdp socket failed")), { once: true });
});
this.ws.addEventListener("message", ev => {
const raw = typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8");
let m; try { m = JSON.parse(raw); } catch { return; }
if (m.id && this.wait.has(m.id)) {
const p = this.wait.get(m.id); this.wait.delete(m.id);
m.error ? p.no(new Error(m.error.message)) : p.ok(m.result);
return;
}
const hs = m.method && this.handlers.get(m.method);
if (hs) for (const h of hs) { try { h(m.params, m.sessionId); } catch {} }
});
}
send(method, params = {}, sessionId) {
const id = ++this.n;
const msg = { id, method, params };
if (sessionId) msg.sessionId = sessionId;
try { this.ws.send(JSON.stringify(msg)); } catch (e) { return Promise.reject(e); }
return new Promise((ok, no) => {
this.wait.set(id, { ok, no });
setTimeout(() => { if (this.wait.delete(id)) no(new Error(method + " timed out")); }, 25000);
});
}
on(m, fn) { if (!this.handlers.has(m)) this.handlers.set(m, new Set()); this.handlers.get(m).add(fn); }
close() { try { this.ws.close(); } catch {} }
}

const broadcast = obj => { const s = "data: " + JSON.stringify(obj) + "\n\n"; for (const c of CH.clients) { try { c.write(s); } catch {} } };
const sidOf = targetId => { for (const [sid, v] of CH.sessions) if (v.targetId === targetId) return sid; return null; };
const activeSid = () => CH.active && sidOf(CH.active);

async function listTabs() {
if (!CH.cdp) return [];
const r = await CH.cdp.send("Target.getTargets").catch(() => ({ targetInfos: [] }));
CH.tabs = r.targetInfos.filter(t => t.type === "page").map(t => ({ id: t.targetId, url: t.url, title: t.title }));
if (!CH.tabs.some(t => t.id === CH.active)) CH.active = CH.tabs[0] ? CH.tabs[0].id : null;
return CH.tabs;
}
async function broadcastTabs() { await listTabs(); broadcast({ t: "tabs", tabs: CH.tabs, active: CH.active }); }
let tabsTimer = null;
function broadcastTabsSoon() {
if (tabsTimer) return;
tabsTimer = setTimeout(() => { tabsTimer = null; broadcastTabs().catch(() => {}); }, 220);
}

async function startCast(sid) {
if (!CH.cdp || !sid) return;
try {
await CH.cdp.send("Page.startScreencast", { format: "jpeg", quality: CH.quality, maxWidth: FR.vw, maxHeight: FR.vh, everyNthFrame: 1 }, sid);
} catch {}
}
async function stopCast(sid) {
if (!CH.cdp || !sid) return;
try { await CH.cdp.send("Page.stopScreencast", {}, sid); } catch {}
}

async function setActive(targetId) {
CH.active = targetId;
CH.cursor = "";
dropFrame();
broadcast({ t: "cur", c: "default" });
for (const [sid, v] of CH.sessions) {
if (v.targetId === targetId) startCast(sid);
else stopCast(sid);
}
await CH.cdp.send("Target.activateTarget", { targetId }).catch(() => {});
broadcastTabs();
}

async function applyStealth(sid) {
const s = CH.cdp;
const meta = {
brands: [
{ brand: "Chromium", version: CHROME_MAJOR },
{ brand: "Google Chrome", version: CHROME_MAJOR },
{ brand: "Not?A_Brand", version: "24" }
],
fullVersion: CHROME_MAJOR + ".0.0.0",
platform: "Linux", platformVersion: "6.5.0", architecture: "x86",
model: "", mobile: false, bitness: "64", wow64: false
};
await s.send("Emulation.setUserAgentOverride", { userAgent: UA, acceptLanguage: "en-US,en;q=0.9", platform: "Linux x86_64", userAgentMetadata: meta }, sid).catch(() => {});
await s.send("Emulation.setHardwareConcurrencyOverride", { hardwareConcurrency: 8 }, sid).catch(() => {});
await s.send("Emulation.setTimezoneOverride", { timezoneId: "America/New_York" }, sid).catch(() => {});
await s.send("Emulation.setLocaleOverride", { locale: "en-US" }, sid).catch(() => {});
await s.send("Network.setExtraHTTPHeaders", { headers: { "accept-language": "en-US,en;q=0.9" } }, sid).catch(() => {});
function surfBody() {
  try {
    Object.defineProperty(screen, 'availHeight', { get: () => 728, configurable: true });
    Object.defineProperty(screen, 'availWidth', { get: () => 1366, configurable: true });
  } catch (e) {}
  let n = 0;
  function gl() { try { const c = document.createElement('canvas'); const g = c.getContext('webgl'); if (!g) return 'null'; const d = g.getExtension('WEBGL_debug_renderer_info'); return d ? g.getParameter(d.UNMASKED_RENDERER_WEBGL) : 'no-ext'; } catch (e) { return 'err'; } }
  function send() {
    if (n > 60) return;
    n++;
    const tk = document.querySelector('input[name="cf-turnstile-response"],textarea[name="cf-turnstile-response"]');
    const fr = [].slice.call(document.querySelectorAll('iframe')).map(f => (f.src || '').slice(0, 120));
    const wd = document.querySelector('.cf-turnstile, #cf-turnstile, [data-sitekey]');
    const o = {
      t: new Date().toISOString(), host: location.host, path: location.pathname,
      ih: innerHeight, iw: innerWidth, ow: outerWidth, oh: outerHeight,
      sw: screen.width, sh: screen.height, saw: screen.availWidth, sah: screen.availHeight,
      wd: navigator.webdriver, focus: document.hasFocus(), vis: document.visibilityState,
      webgl: gl(), iframes: fr.length, frameSrcs: fr,
      token: !!(tk && tk.value && tk.value.length > 10),
      widget: wd ? (wd.innerText || '').slice(0, 140) : '',
      body: (document.body ? (document.body.innerText || '') : '').slice(0, 400),
    };
    try { fetch('http://127.0.0.1:8080/api/probe', { method: 'POST', mode: 'cors', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify(o), keepalive: true }).catch(() => {}); } catch (e) {}
  }
  send();
  setInterval(send, 1500);
}
await s.send("Page.addScriptToEvaluateOnNewDocument", { source: srcOf(stealthBody) }, sid).catch(() => {});
await s.send("Runtime.addBinding", { name: "__vcur" }, sid).catch(() => {});
await s.send("Page.addScriptToEvaluateOnNewDocument", { source: srcOf(cursorBody) }, sid).catch(() => {});
await s.send("Page.addScriptToEvaluateOnNewDocument", { source: srcOf(surfBody) }, sid).catch(() => {});
await s.send("Runtime.evaluate", { expression: srcOf(cursorBody) }, sid).catch(() => {});
}

async function attach(targetId) {
const { sessionId } = await CH.cdp.send("Target.attachToTarget", { targetId, flatten: true });
CH.sessions.set(sessionId, { targetId });
for (const m of ["Page.enable", "Runtime.enable", "Network.enable"]) await CH.cdp.send(m, {}, sessionId).catch(() => {});
await applyStealth(sessionId);
if (targetId === CH.active) startCast(sessionId);
return sessionId;
}

async function newTarget(url = "about:blank") {
const { targetId } = await CH.cdp.send("Target.createTarget", { url });
await attach(targetId);
await setActive(targetId);
return targetId;
}

async function navTo(raw) {
let url = String(raw || "").trim();
if (!url) return;
if (/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) { /* ok */ }
else if (/^localhost(:\d+)?(\/|$)/i.test(url)) url = "http://" + url;
else if (/^[\w-]+(\.[\w-]+)+(\/|$)/.test(url)) url = "https://" + url;
else url = "https://duckduckgo.com/?q=" + encodeURIComponent(url);
const sid = activeSid();
if (!sid) { const t = await newTarget(url); return sidOf(t); }
await CH.cdp.send("Page.navigate", { url }, sid).catch(() => {});
return sid;
}

const KEYMAP = { Enter: ["Enter", "Enter", 13], Backspace: ["Backspace", "Backspace", 8], Tab: ["Tab", "Tab", 9], Escape: ["Escape", "Escape", 27], ArrowUp: ["ArrowUp", "ArrowUp", 38], ArrowDown: ["ArrowDown", "ArrowDown", 40], ArrowLeft: ["ArrowLeft", "ArrowLeft", 37], ArrowRight: ["ArrowRight", "ArrowRight", 39], Home: ["Home", "Home", 36], End: ["End", "End", 35], PageUp: ["PageUp", "PageUp", 33], PageDown: ["PageDown", "PageDown", 34], Delete: ["Delete", "Delete", 46], F5: ["F5", "F5", 116], F11: ["F11", "F11", 122] };

function modBits(parts) {
let mods = 0;
for (const p of parts) {
const l = p.toLowerCase();
if (l === "control" || l === "ctrl") mods |= 2;
if (l === "shift") mods |= 8;
if (l === "alt") mods |= 1;
if (l === "meta") mods |= 4;
}
return mods;
}

async function sendKey(spec) {
const sid = activeSid(); if (!sid) return;
const parts = String(spec).split("+");
const name = parts.pop();
const mods = modBits(parts);
const known = KEYMAP[name];
const key = known ? known[0] : name;
const code = known ? known[1] : (name.length === 1 ? "Key" + name.toUpperCase() : name);
const vk = known ? known[2] : name.toUpperCase().charCodeAt(0);
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods }, sid).catch(() => {});
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods }, sid).catch(() => {});
}

async function typeChar(ch) {
const sid = activeSid(); if (!sid) return;
const shift = ch !== ch.toLowerCase() && /[a-zA-Z]/.test(ch);
const code = /[a-zA-Z]/.test(ch) ? "Key" + ch.toUpperCase()
: /[0-9]/.test(ch) ? "Digit" + ch
: ch === " " ? "Space" : ch;
const vk = ch.length === 1 ? ch.toUpperCase().charCodeAt(0) : 0;
const mods = shift ? 8 : 0;
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: ch, code, text: ch, unmodifiedText: ch, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods }, sid).catch(() => {});
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: ch, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods }, sid).catch(() => {});
}

const BTN = { left: "left", right: "right", middle: "middle" };
const BIT = { left: 1, right: 2, middle: 4 };

async function mouseEvent(kind, b) {
const sid = activeSid(); if (!sid) return;
const button = BTN[b.button] || "left";
const x = Math.round(b.x || 0), y = Math.round(b.y || 0);
if (kind === "hover") {
await CH.cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: "none", buttons: 0, pointerType: "mouse" }, sid).catch(() => {});
return;
}
if (kind === "move") {
await CH.cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: b.buttons ? button : "none", buttons: b.buttons || 0, pointerType: "mouse" }, sid).catch(() => {});
return;
}
if (kind === "press") {
await CH.cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button, buttons: BIT[button] || 1, clickCount: b.clicks || 1, pointerType: "mouse" }, sid).catch(() => {});
return;
}
if (kind === "release") {
await CH.cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button, buttons: 0, clickCount: b.clicks || 1, pointerType: "mouse" }, sid).catch(() => {});
return;
}
if (kind === "wheel") {
await CH.cdp.send("Input.dispatchMouseEvent", { type: "mouseWheel", x, y, button: "none", buttons: 0, deltaX: b.dx || 0, deltaY: b.dy || 0, pointerType: "mouse" }, sid).catch(() => {});
}
}

async function setViewport(w, h) {
const sid = activeSid(); if (!sid || !CH.cdp) return;
FR.vw = Math.max(360, Math.min(1920, Math.round(Number(w) || 1280)));
FR.vh = Math.max(260, Math.min(1200, Math.round(Number(h) || 800)));
await CH.cdp.send("Emulation.setDeviceMetricsOverride", { width: FR.vw, height: FR.vh, deviceScaleFactor: CH.dpr, mobile: false }, sid).catch(() => {});
await stopCast(sid);
dropFrame();
await startCast(sid);
}

async function setQuality(q) {
CH.quality = Math.max(40, Math.min(95, Math.round(Number(q) || CH.quality)));
const sid = activeSid();
if (sid) { await stopCast(sid); dropFrame(); await startCast(sid); }
return CH.quality;
}

async function chromeStart() {
if (CH.running && CH.cdp) return { ok: true };
const bin = chromeBin();
if (!bin) throw new Error("no chrome binary — run the install line, or set CHROME_BIN");
await ensureXvfb(XV, 1440, 900);
CH.display = XV;
CH.displayReady = displayLive(XV);
const args = [
"--no-sandbox", "--remote-debugging-port=9222",
    "--disable-blink-features=AutomationControlled",
    "--enable-unsafe-swiftshader",
"--user-data-dir=" + PROFILE,
"--no-first-run", "--no-default-browser-check", "--no-service-autorun",
"--disable-blink-features=AutomationControlled",
"--disable-features=Translate,OptimizationHints,MediaRouter,AcceptCHFrame",
/* swiftshader: without it there is no webgl at all, which is a loud tell */
"--disable-dev-shm-usage", "--use-gl=angle", "--use-angle=swiftshader",
"--enable-unsafe-swiftshader", "--mute-audio",
"--force-device-scale-factor=" + CH.dpr,
"--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding",
"--disable-background-timer-throttling",
"--window-size=1280,890", "--window-position=0,0",
"--lang=en-US", "--accept-lang=en-US,en;q=0.9",
"--user-agent=" + UA,
"about:blank"
];
if (CH.proxy) args.unshift("--proxy-server=" + CH.proxy);
CH.proc = spawn(bin, args, { env: { ...process.env, DISPLAY: XV }, stdio: ["ignore", "pipe", "pipe"] });
CH.proc.stderr.on("data", d => { const s = d.toString(); if (/error|fail/i.test(s)) broadcast({ t: "meta", note: s.slice(0, 200) }); });
CH.proc.on("exit", () => {
CH.running = false; CH.cdp = null; CH.sessions.clear();
dropFrame();
broadcast({ t: "dead", why: "chrome exited" });
broadcastTabs().catch(() => {});
});

let wsUrl = null;
for (let i = 0; i < 160; i++) {
await sleep(150);
try {
const r = await fetch("http://127.0.0.1:9222/json/version", { signal: AbortSignal.timeout(800) });
const j = await r.json();
wsUrl = j.webSocketDebuggerUrl;
if (wsUrl) break;
} catch {}
}
if (!wsUrl) { try { CH.proc.kill("SIGKILL"); } catch {} CH.proc = null; throw new Error("chrome debug port never opened"); }

CH.cdp = new CDP(wsUrl);
await CH.cdp.connect();
CH.running = true;

CH.cdp.on("Target.targetCreated", p => { if (p.targetInfo.type === "page") broadcastTabsSoon(); });
CH.cdp.on("Target.targetDestroyed", () => broadcastTabsSoon());
CH.cdp.on("Target.targetInfoChanged", () => broadcastTabsSoon());
CH.cdp.on("Page.screencastFrame", (p, sid) => {
if (CH.sessions.get(sid)?.targetId !== CH.active) {
CH.cdp.send("Page.screencastFrameAck", { sessionId: p.sessionId }, sid).catch(() => {});
return;
}
pushFrame(p, sid);
});
CH.cdp.on("Runtime.bindingCalled", p => {
if (p.name !== "__vcur") return;
const c = String(p.payload || "default") || "default";
if (c === CH.cursor) return;
CH.cursor = c;
broadcast({ t: "cur", c });
});
CH.cdp.on("Page.frameNavigated", p => {
if (p.frame && !p.frame.parentId) broadcast({ t: "meta", url: p.frame.url, downloads: [...CH.downloads.values()], mode: "headful", display: CH.display, displayReady: CH.displayReady });
broadcastTabsSoon();
});
CH.cdp.on("Browser.downloadWillBegin", p => {
const rec = { id: p.guid, name: p.suggestedFilename, bytes: 0, state: "saving", ts: Date.now(), file: path.join(DL, p.guid) };
CH.downloads.set(rec.id, rec);
broadcast({ t: "dl", rec });
});
CH.cdp.on("Browser.downloadProgress", p => {
const rec = CH.downloads.get(p.guid);
if (!rec) return;
rec.bytes = p.receivedBytes || rec.bytes;
rec.state = p.state === "completed" ? "ready" : p.state === "canceled" ? "failed" : "saving";
if (rec.state === "failed") rec.error = "cancelled";
broadcast({ t: "dl", rec });
});

await CH.cdp.send("Target.setDiscoverTargets", { discover: true }).catch(() => {});
await CH.cdp.send("Browser.setDownloadBehavior", { behavior: "allowAndName", downloadPath: DL, eventsEnabled: true }).catch(() => {});

const targets = await CH.cdp.send("Target.getTargets").catch(() => ({ targetInfos: [] }));
const first = targets.targetInfos.find(t => t.type === "page");
if (first) { await attach(first.targetId); await setActive(first.targetId); }
else await newTarget("about:blank");

setTimeout(() => { navTo("https://duckduckgo.com/").catch(() => {}); }, 600);

return { ok: true, display: CH.display, displayReady: CH.displayReady, quality: CH.quality };
}

async function chromeClose() {
dropFrame();
for (const c of CH.clients) { try { c.end(); } catch {} }
CH.clients.clear();
if (CH.cdp) { CH.cdp.close(); CH.cdp = null; }
CH.sessions.clear();
CH.running = false;
CH.active = null;
CH.cursor = "";
if (CH.proc) { try { CH.proc.kill("SIGTERM"); } catch {} CH.proc = null; }
}

async function chromeSave() {
const sid = activeSid();
if (!sid) throw new Error("no tab");
const r = await CH.cdp.send("Runtime.evaluate", { expression: "document.documentElement.outerHTML", returnByValue: true }, sid);
const html = r.result?.value || "";
const id = crypto.randomBytes(6).toString("hex");
const name = "page-" + new Date().toISOString().replace(/[:.]/g, "-") + ".html";
const file = path.join(DL, id + ".html");
await fsp.writeFile(file, html);
const rec = { id, name, bytes: Buffer.byteLength(html), state: "ready", ts: Date.now(), file };
CH.downloads.set(id, rec);
broadcast({ t: "dl", rec });
return rec;
}

/* ------------------------------------------------------------------ venice signup */
/* the whole loop from the shell script, but server-side: a tab is driven over
CDP. identity of an inbox row is its code plus its HH:MM; the alias inside the
opened message is the only hard proof that a row belongs to this cycle, so it
is checked before the timestamp is trusted. */
const SFILE = path.join(DATA, "signup.json");
const ALIAS_FILE = path.join(DATA, "used-aliases.txt");
const CODES_FILE = path.join(DATA, "used-codes.txt");
const SIGNUP_URL = "https://venice.ai/sign-up";
const TUTA_HOSTS = ["https://app.tuta.com/", "https://app.tutanota.com/", "https://tuta.com/login"];
const EMAIL_SEL = "input[type=email],input[name=emailAddress],input[autocomplete=email]";
const CODE_SEL = "input[inputmode=numeric],input[name=code],input[autocomplete='one-time-code']";
const TEXT_SEL = "input[type=text]:not([name=code]),input:not([type])";
const TURNSTILE = 'iframe,[class*="turnstile"],[id*="turnstile"],[class*="protect"],[data-clerk-protect],[role="checkbox"],input[type="checkbox"]';
const OFFSITE = /appleid\.apple\.com|accounts\.google\.com|login\.microsoftonline\.com|github\.com\/login/i;
const REJECT_TEXT = /already (?:registered|in use|exists|taken)|not allowed|isn.t allowed|disposable|invalid email|not a valid email|too many|try again later/i;
const CODE_BAD = /incorrect code|invalid code|code is invalid|wrong code|code (?:has )?expired|code is incorrect|verification code is (?:invalid|incorrect)/i;

/* punctuation needs real VK codes — charCodeAt gives 46 for "." which is VK_DELETE */
const PUNCT = {
".": ["Period", 190, false], "-": ["Minus", 189, false], "_": ["Minus", 189, true],
"@": ["Digit2", 50, true], "!": ["Digit1", 49, true], "*": ["Digit8", 56, true],
"+": ["Equal", 187, true], "=": ["Equal", 187, false], "/": ["Slash", 191, false],
":": ["Semicolon", 186, true], ";": ["Semicolon", 186, false], "#": ["Digit3", 51, true],
"$": ["Digit4", 52, true], "%": ["Digit5", 53, true], "&": ["Digit7", 55, true],
",": ["Comma", 188, false], "'": ["Quote", 222, false], " ": ["Space", 32, false]
};

/* the panel ships filled, so these are also the fallback whenever the saved file
is missing or blank. nothing here is an env var — env keys are optional. */
const SU_DEFAULTS = {
aliasDomain: "nruututamailcom.33mail.com",
tutaUser: "nruu@tutamail.com",
tutaPass: "wahuiwehaf28728438"
};

const SU = {
running: false, abort: false, stage: "idle", alias: "", job: 0,
batch: null, log: [], clients: new Set(), lastError: "",
config: { ...SU_DEFAULTS }
};
try { Object.assign(SU.config, JSON.parse(fs.readFileSync(SFILE, "utf8"))); } catch {}
for (const k of Object.keys(SU_DEFAULTS)) if (!SU.config[k]) SU.config[k] = SU_DEFAULTS[k];
const suSave = () => fsp.writeFile(SFILE, JSON.stringify(SU.config, null, 2)).catch(() => {});

/* the log feed used to sit in the socket buffer until something else flushed,
which made the client log look dead while a cycle was actually running */
function suSend(rec) {
const s = "data: " + JSON.stringify(rec) + "\n\n";
for (const c of SU.clients) {
try {
c.write(s);
if (c.socket && c.socket.setNoDelay) c.socket.setNoDelay(true);
} catch {}
}
}
function suLog(msg, cls) {
const rec = { t: Date.now(), msg: String(msg).slice(0, 400), cls: cls || "" };
SU.log.push(rec);
if (SU.log.length > 500) SU.log.shift();
suSend({ t: "log", ...rec });
return rec;
}
function suStage(s) {
SU.stage = s;
suSend({ t: "state", state: suState() });
}
function suState() {
return {
running: SU.running, stage: SU.stage, alias: SU.alias, lastError: SU.lastError,
batch: SU.batch,
config: {
aliasDomain: SU.config.aliasDomain, tutaUser: SU.config.tutaUser,
tutaPass: SU.config.tutaPass, tutaPassSet: !!SU.config.tutaPass
}
};
}

/* ---- per-tab network / console recorder, only for the signup tab ---- */
const NET = { tabId: null, sid: null, on: false, net: [], log: [], hooks: [] };
const NET_CAP = 220;

function netPush(arr, rec) {
arr.push(rec);
if (arr.length > NET_CAP) arr.shift();
}
function netInstall(targetId) {
const sid = sidOf(targetId);
if (!sid || NET.sid === sid) return;
NET.tabId = targetId;
NET.sid = sid;
NET.on = true;
NET.net = [];
NET.log = [];
if (!CH.cdp) return;
const hNet = p => {
if (NET.sid !== p.__sid) return;
const url = (p.request && p.request.url) || (p.response && p.response.url) || "";
if (p.type === "Network.loadingFailed") netPush(NET.net, { t: Date.now(), k: "fail", url: (p.request || {}).url || "", status: null, err: p.errorText || "" });
else if (p.type === "Network.responseReceived" && p.response && p.response.status >= 400)
netPush(NET.net, { t: Date.now(), k: "http", url, status: p.response.status, err: "" });
};
const hLog = p => {
if (NET.sid !== p.__sid) return;
const e = p.entry || {};
if (e.level !== "error" && e.level !== "warning") return;
netPush(NET.log, { t: Date.now(), level: e.level, text: String(e.text || "").slice(0, 300), url: e.url || "" });
};
const wrap = (fn, tag) => (p, sid2) => { p.__sid = sid2; fn(p); };
CH.cdp.on("Network.responseReceived", wrap(hNet, "r"));
CH.cdp.on("Network.loadingFailed", wrap(hNet, "f"));
CH.cdp.on("Log.entryAdded", wrap(hLog, "l"));
CH.cdp.send("Log.enable", {}, sid).catch(() => {});
}
function netClear() { NET.net = []; NET.log = []; }
function netStop() { NET.on = false; NET.tabId = null; NET.sid = null; }

async function suNewAlias() {
const dom = (SU.config.aliasDomain || "").trim().replace(/^@/, "");
if (!dom) throw new Error("alias domain not set — put it in the signup panel first");
/* an alias that already produced an account is spent, whether or not it made
   it into the file (a crash between mint and append must not leak one) */
const taken = new Set(vState.accounts.map(a => String(a.label || "").toLowerCase()).filter(Boolean));
for (let i = 0; i < 40; i++) {
const a = "v7-" + Math.random().toString(36).slice(2, 8) + "@" + dom;
if (taken.has(a.toLowerCase())) continue;
const seen = (await fsp.readFile(ALIAS_FILE, "utf8").catch(() => "")).toLowerCase();
if (seen.includes(a.toLowerCase())) continue;
await fsp.appendFile(ALIAS_FILE, a + " " + new Date().toISOString() + "\n").catch(() => {});
return a;
}
throw new Error("could not mint a unique alias");
}

async function suEval(sid, body) {
const r = await CH.cdp.send("Runtime.evaluate",
{ expression: "(() => { " + body + " })()", returnByValue: true, awaitPromise: true }, sid);
if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
return r.result ? r.result.value : undefined;
}
const suText = sid => suEval(sid, "return document.body.innerText");

async function suType(sid, text) {
for (const ch of text) {
let code, vk, shift;
if (/[a-zA-Z]/.test(ch)) { code = "Key" + ch.toUpperCase(); vk = ch.toUpperCase().charCodeAt(0); shift = /[A-Z]/.test(ch); }
else if (/[0-9]/.test(ch)) { code = "Digit" + ch; vk = ch.charCodeAt(0); shift = false; }
else if (PUNCT[ch]) { [code, vk, shift] = PUNCT[ch]; }
else { code = ch; vk = 0; shift = false; }
const mods = shift ? 8 : 0;
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyDown", text: ch, unmodifiedText: ch, key: ch, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods }, sid).catch(() => {});
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: ch, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods }, sid).catch(() => {});
await sleep(25 + Math.random() * 55);
}
}
async function suEnter(sid) {
for (const type of ["keyDown", "keyUp"]) {
await CH.cdp.send("Input.dispatchKeyEvent", { type, key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 }, sid);
}
}
async function suClickAt(sid, x, y) {
await CH.cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: "none", buttons: 0 }, sid).catch(() => {});
await sleep(60);
await CH.cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1 }, sid).catch(() => {});
await sleep(50);
await CH.cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", buttons: 0, clickCount: 1 }, sid).catch(() => {});
}
async function suClickText(sid, re) {
const box = await suEval(sid, `const rx = new RegExp(${JSON.stringify(re.source)}, "i"); const el = [...document.querySelectorAll("button,[role=button],input[type=submit],a")] .find(e => rx.test((e.innerText || e.value || e.getAttribute("aria-label") || "").trim()) && e.offsetParent !== null && !e.disabled); if (!el) return null; const r = el.getBoundingClientRect(); if (r.width < 2 || r.height < 2) return null; return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2), label: (el.innerText || el.value || "").trim().slice(0, 30) };`);
if (!box) return false;
await suClickAt(sid, box.x, box.y);
return box.label || "button";
}
async function suFocus(sid, sel) {
return suEval(sid, `const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find(e => e.offsetParent !== null); if (!el) return false; el.focus(); if (el.select) el.select(); return true;`);
}
const suVal = (sid, sel) => suEval(sid, `const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find(e => e.offsetParent !== null); return el ? el.value : null;`);

/* type, verify, and only fall back to harder methods when the field disagrees.
NOTE: this is the FORM FIELD filler. The pool filler is suFillPool below —
two same-named top-level functions is a hard SyntaxError in a module. */
async function suFill(sid, sel, text) {
if (!(await suFocus(sid, sel))) return false;
await CH.cdp.send("Input.insertText", { text }, sid).catch(() => {});
await sleep(110);
if ((await suVal(sid, sel)) === text) return true;

await suFocus(sid, sel);
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "a", code: "KeyA", windowsVirtualKeyCode: 65, modifiers: 2 }, sid).catch(() => {});
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "a", code: "KeyA", windowsVirtualKeyCode: 65, modifiers: 2 }, sid).catch(() => {});
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 }, sid).catch(() => {});
await CH.cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 }, sid).catch(() => {});
await suType(sid, text);
await sleep(130);
if ((await suVal(sid, sel)) === text) return true;

await suEval(sid, `const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find(e => e.offsetParent !== null); if (!el) return false; const set = Object.getOwnPropertyDescriptor(el.constructor.prototype, "value").set; set.call(el, ${JSON.stringify(text)}); el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true })); return true;`);
await sleep(130);
const got = await suVal(sid, sel);
if (got !== text) throw new Error("field " + sel + " would not take the value (got " + JSON.stringify(got) + ")");
suLog("field needed the DOM setter: " + sel, "w");
return true;
}

async function suWait(sid, expr, ms, what) {
const end = Date.now() + ms;
while (Date.now() < end) {
if (SU.abort) throw new Error("aborted");
if (await suEval(sid, "return !!(" + expr + ")").catch(() => false)) return true;
await sleep(320);
}
throw new Error("timeout waiting for " + (what || expr.slice(0, 40)));
}

const suDead = sid => suEval(sid,
"return /chromewebdata|can.t be reached|DNS_PROBE|ERR_NAME|ERR_CONNECTION|ERR_TUNNEL/.test(location.href + ' ' + document.body.innerText)")
.catch(() => true);

const suStateOf = sid => suEval(sid, `
  const vis = e => e && e.offsetParent !== null && !e.disabled;
  const q = sel => [...document.querySelectorAll(sel)].filter(vis)[0] || null;
  const txt = document.body.innerText.replace(/\\s+/g, " ");
  const em = q(${JSON.stringify(EMAIL_SEL)});
  const pw = q("input[type=password]");
  return {
    url: location.href,
    offsite: ${OFFSITE}.test(location.href),
    hasEmail: !!em, emailEmpty: !!em && !em.value,
    emailVal: em ? em.value : "",
    hasPw: !!pw, pwEmpty: !!pw && !pw.value,
    code: !!q(${JSON.stringify(CODE_SEL)}),
    turnstile: !!document.querySelector(${JSON.stringify(TURNSTILE)}),
    token: (() => { const el = document.querySelector('input[name="cf-turnstile-response"]'); return !!(el && el.value && el.value.length > 10); })(),
    fields: [...document.querySelectorAll("input:not([type=hidden]),select,textarea")].filter(vis).length,
    heading: /create your venice account/i.test(txt),
    clerk: !!(window.Clerk || window.clerk),
    session: !!(window.Clerk && window.Clerk.session),
    txt: txt.slice(0, 600)
  };
`);

const genPass = () => "Vv" + Math.random().toString(36).slice(2, 10) + "9!";
const CODE_RE = /(?<!\d)(\d{6})(?!\d)/g;

async function suOpenTuta() {
const t = await CH.cdp.send("Target.getTargets").catch(() => ({ targetInfos: [] }));
const hit = t.targetInfos.find(x => x.type === "page" && /tuta.com|tutanota.com/.test(x.url));
if (hit) {
const sid = sidOf(hit.targetId) || await attach(hit.targetId);
if (!(await suDead(sid))) return sid;
}
const targetId = await newTarget("about:blank");
const sid = sidOf(targetId);
for (const url of TUTA_HOSTS) {
await CH.cdp.send("Page.navigate", { url }, sid).catch(() => {});
await sleep(4200);
if (!(await suDead(sid))) { suLog("tuta: loaded " + url); return sid; }
suLog("tuta: " + url + " did not load", "w");
}
throw new Error("no tuta host loaded");
}

const suListScore = async sid => ((await suText(sid).catch(() => "")) || "").match(/\d{1,2}:\d{2}/g)?.length || 0;

/* an opened message hides the list, so come back to the inbox before comparing */
async function suEnsureList(sid) {
if ((await suListScore(sid)) >= 3) return true;
for (let i = 0; i < 5; i++) {
const clicked = await suEval(sid, `const el = [...document.querySelectorAll("a,button,div[role=button],li,span")] .filter(e => e.offsetParent !== null && /^inbox$/i.test((e.innerText || "").trim()))[0]; if (!el) return false; el.click(); return true;`);
if (!clicked) await suEnter(sid).catch(() => {});
await sleep(1700);
if ((await suListScore(sid)) >= 3) return true;
}
return false;
}

async function suTutaLogin(sid) {
await suWait(sid, "document.querySelector('input[type=email],input[type=text],input[type=password]')", 35000, "the tuta login form");
await sleep(1000);
await suClickText(sid, /^(accept|accept all|allow all|got it|agree|ok)$/i).catch(() => {});
const user = SU.config.tutaUser;
const pass = SU.config.tutaPass;
if (!user || !pass) throw new Error("tuta credentials not set");
const userField = "input[type=email],input[type=text]";
if (await suEval(sid, "return !!document.querySelector('input[type=password]')")) {
await suFill(sid, userField, user);
} else {
await suFill(sid, userField, user);
await sleep(400);
if (!(await suClickText(sid, /next|continue|weiter|login|sign ?in|anmelden|submit/i))) await suEnter(sid);
await sleep(1800);
}
await suWait(sid, "document.querySelector('input[type=password]')", 30000, "the password field");
await suFill(sid, "input[type=password]", pass);
await sleep(350);
if (!(await suClickText(sid, /^(login|sign ?in|anmelden|next|continue|submit)$/i))) await suEnter(sid);
const inboxUp = `(() => {
  if (/\\/login/.test(location.href)) return false;
  const vis = e => e && e.offsetParent !== null;
  return ![...document.querySelectorAll("input[type=password]")].some(vis);
})()`;
try { await suWait(sid, inboxUp, 60000, "the inbox"); }
catch (e) {
  const now = await suEval(sid, "return location.href").catch(() => "");
  const txt = await suText(sid).catch(() => "");
  suLog("tuta: not in the inbox after login — " + now.slice(0, 60) + " | " + txt.replace(/\s+/g, " ").slice(0, 160), "e");
  if (/\/login/.test(now)) throw e;
  suLog("tuta: url is off the login form, carrying on", "w");
}
const t = await suText(sid);
if (/invalid|wrong|falsch|incorrect/i.test(t.slice(0, 800))) throw new Error("tuta refused the login");
suLog("tuta: logged in");
}

/* a live tuta session renders the inbox straight away, but the app keeps a
   password input mounted inside the login dialog, so testing for its mere
   presence said "needs login" on an already-loaded inbox and the retry then
   waited forever. only a VISIBLE password field counts. */
async function suTutaReady(sid) {
const u = await suEval(sid, "return location.href");
const onLogin = /\/login/.test(u);
const visPw = await suEval(sid, "return [...document.querySelectorAll('input[type=password]')].some(e => e.offsetParent !== null)").catch(() => false);
if (onLogin || visPw) await suTutaLogin(sid);
if (!(await suEnsureList(sid))) suLog("tuta: inbox list not detected — continuing anyway", "w");
}

/* every visible code, with the HH:MM that sits in front of it */
async function suRows(sid) {
const t = await suText(sid);
return [...t.matchAll(CODE_RE)].map(m => {
const before = t.slice(Math.max(0, m.index - 130), m.index);
const hm = /(\d{1,2}):(\d{2})\s*$/.exec(before.replace(/\s+$/, "")) || /(\d{1,2}):(\d{2})/.exec(before.slice(-24));
let ts = 0;
if (hm) { const d = new Date(); d.setHours(+hm[1], +hm[2], 0, 0); ts = d.getTime(); if (ts > Date.now() + 3600000) ts -= 86400000; }
return {
code: m[1], ts,
ctx: t.slice(Math.max(0, m.index - 110), m.index + 70).replace(/\s+/g, " "),
preview: t.slice(Math.max(0, m.index - 200), m.index + 200).replace(/\s+/g, " ")
};
});
}
const suRowKeys = async sid => new Set((await suRows(sid)).map(r => r.code));

/* open the row that carries this code, hand back the message text, return to the
list. empty string means the row could not be opened. */
async function suOpenRow(sid, code) {
const box = await suEval(sid, `const rx = new RegExp("(^|\\\\D)" + ${JSON.stringify(code)} + "(\\\\D|$)"); const rows = [...document.querySelectorAll("div,li,a,span")] .filter(e => e.offsetParent !== null && rx.test(e.innerText || "") && (e.innerText || "").length < 400) .sort((a, b) => (a.innerText || "").length - (b.innerText || "").length); const el = rows[0]; if (!el) return null; const r = el.getBoundingClientRect(); if (r.width < 4 || r.height < 4) return null; return { x: Math.round(r.left + Math.min(40, r.width / 2)), y: Math.round(r.top + r.height / 2) };`);
if (!box) return "";
await suClickAt(sid, box.x, box.y);
let body = "";
for (let i = 0; i < 6; i++) {
await sleep(430);
body = (await suText(sid).catch(() => "")) || "";
if (body.length > 500 && (await suListScore(sid)) < 3) break;
}
await suEnsureList(sid);
return body;
}

/* the floor is the submit, not the wait: nothing that already sat in the inbox
when this cycle submitted can win. the alias in the opened message is checked
first, and the timestamp only decides when the alias is not visible at all. */
/* a row only counts if it is not already spent, and if any alias visible in it
   is ours. codes consumed by earlier cycles live in a file so a restarted
   process cannot pick one up again. */
async function suFreshCode(sid, baseline, submittedAt, alias) {
await suEnsureList(sid);
const end = Date.now() + 150000;
const floor = Math.max(0, (submittedAt || Date.now()) - 5000);
const checked = new Set(), rejected = new Set();
const used = new Set((await fsp.readFile(CODES_FILE, "utf8").catch(() => ""))
.split("\n").map(l => l.split(/\s+/)[0]).filter(Boolean));
const anyAlias = /v7-[a-z0-9]{4,8}@[a-z0-9.-]+/i;
let relaxed = false, lastLog = 0, fallback = null;

const take = (code, why) => {
suLog("code " + code + " — " + why, why.includes("alias") ? "s" : "w");
baseline.add(code);
fsp.appendFile(CODES_FILE, code + " " + new Date().toISOString() + "\n").catch(() => {});
return code;
};

while (Date.now() < end) {
if (SU.abort) throw new Error("aborted");
const rows = (await suRows(sid)).filter(x => {
if (baseline.has(x.code) || rejected.has(x.code) || used.has(x.code)) return false;
if (!/verification code|is your code|security code|venice/i.test(x.ctx)) return false;
/* a row that names some other alias belongs to some other cycle */
const named = (x.preview.match(anyAlias) || [])[0];
if (named && alias && named.toLowerCase() !== alias.toLowerCase()) return false;
return true;
});
const fresh = rows.filter(x => x.ts && x.ts >= floor).sort((a, b) => b.ts - a.ts);
const pool = fresh.length ? fresh : (relaxed ? [...rows].sort((a, b) => b.ts - a.ts) : []);

const todo = pool.filter(x => !checked.has(x.code)).slice(0, 3);
for (const cand of todo) {
checked.add(cand.code);
if (alias && cand.preview.toLowerCase().includes(alias.toLowerCase())) return take(cand.code, "alias in the row preview");
const body = await suOpenRow(sid, cand.code);
if (body && alias && body.toLowerCase().includes(alias.toLowerCase())) return take(cand.code, "alias confirmed in the message");
if (body && alias && !body.toLowerCase().includes("venice") && !body.toLowerCase().includes("code")) rejected.add(cand.code);
}
if (pool.length) {
fallback = pool[0].code;
if (pool.length === 1) return take(fallback, "only candidate, alias not in the body");
if (Date.now() - (submittedAt || 0) > 25000) return take(fallback, "newest by timestamp, alias never visible");
}

if (!relaxed && Date.now() > end - 55000) { relaxed = true; suLog("relaxing the freshness floor", "w"); }
if (Date.now() - lastLog > 15000) { lastLog = Date.now(); suLog("waiting for a fresh code…"); }
await sleep(1400);
}
if (fallback) return take(fallback, "fallback after the window");
throw new Error("no fresh code arrived in 150s");
}

const suCookie = async sid => {
const r = await CH.cdp.send("Network.getCookies", { urls: ["https://clerk.venice.ai"] }, sid).catch(() => ({}));
const c = (r.cookies || []).find(x => x.name === "__client" && x.value);
return c ? c.value : null;
};

/* sign out through clerk and wipe every trace of the client. a cookie delete is
not enough on its own: clerk re-hydrates from localStorage and re-sets __client
before the next paint, so the component keeps rendering from the pinned client
and never mounts its form. the __client_uat pair is a second hydration path. */
async function suResetClient(sid) {
const live = await suEval(sid, "return !!(window.Clerk && window.Clerk.session)").catch(() => false);
if (live) await suEval(sid, "return window.Clerk.signOut().then(() => true).catch(() => false)").catch(() => false);
const all = await CH.cdp.send("Network.getCookies", { urls: ["https://clerk.venice.ai", "https://venice.ai"] }, sid).catch(() => ({ cookies: [] }));
for (const c of (all.cookies || [])) {
if (!/^__client|^__session|^clerk_active_context/.test(c.name)) continue;
await CH.cdp.send("Network.deleteCookies", { name: c.name, url: "https://" + String(c.domain || "").replace(/^\./, "") + "/" }, sid).catch(() => {});
}
for (const origin of ["https://venice.ai", "https://clerk.venice.ai"]) {
await CH.cdp.send("Storage.clearDataForOrigin", { origin, storageTypes: "all" }, sid).catch(() => {});
}
if (live) await sleep(400);
}
const suClearClerk = sid => suResetClient(sid);

/* the recorder is per-tab and only keeps the last few; dump them when a mount
fails so the bundle names the reason instead of a blank card */
function suBlankEvidence() {
const bad = [
...NET.net.filter(n => n.k === "fail" || (n.status && n.status >= 400)),
...NET.log.filter(l => l.level === "error")
].slice(-8);
for (const n of bad) {
const what = n.status ? "HTTP " + n.status + " " : n.level ? "console: " : "fail ";
suLog("behind the blank card: " + what + String(n.url || n.text || "").slice(0, 120), "e");
}
return bad.length;
}

/* the cloudflare checkbox is a cross-origin iframe. a real click at its
   coordinates reaches it, but the click alone proves nothing — the widget writes
   a token into a hidden input when it passes. click, then look for that token. */
/* find the challenge by geometry. visible iframes first, then checkbox roles,
   then anything named after the widget. scroll it into view before measuring —
   the pane can be 330px tall and the card is taller, so an unscrolled rect is
   off-screen and a click at that y lands on nothing. */
/* find the challenge by geometry. visible iframes first, then checkbox roles,
   then anything named after the widget. scroll it in, and if the rect is still
   off-screen move the window too — the pane can be 330px tall and the card is
   taller, so an off-screen rect means a click at that y hits nothing. */
/* find the challenge by geometry. a real checkbox is small; the protect card
   around it is 400px wide. candidates sort by area so the box wins, and a wide
   winner is labelled "container" because clicking card text does nothing.
   scroll it in, and move the window if it is still off-screen. */
async function suFindChallenge(sid) {
return await suEval(sid, `
const vis = e => {
  if (!e) return false;
  const r = e.getBoundingClientRect();
  const c = getComputedStyle(e);
  return r.width > 14 && r.height > 14 && c.visibility !== "hidden" && c.display !== "none" && c.opacity !== "0";
};
const cands = [
  ...document.querySelectorAll("iframe"),
  ...document.querySelectorAll('[role="checkbox"],input[type="checkbox"]'),
  ...document.querySelectorAll('[class*="turnstile"],[id*="turnstile"],[class*="protect"],[data-clerk-protect]')
].filter(vis).sort((a, b) => {
  const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
  return ra.width * ra.height - rb.width * rb.height;
});
if (!cands.length) return null;
const el = cands[0];
try { el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" }); } catch (e) { try { el.scrollIntoView(); } catch (e2) {} }
let r = el.getBoundingClientRect();
if (r.top < 4 || r.bottom > innerHeight - 4) {
  window.scrollBy(0, Math.round(r.top - Math.max(40, innerHeight / 3)));
  r = el.getBoundingClientRect();
}
return {
  tag: el.tagName,
  cls: String(el.className || "").slice(0, 40),
  left: Math.round(r.left), top: Math.round(r.top),
  w: Math.round(r.width), h: Math.round(r.height),
  wide: r.width > 200,
  vw: innerWidth, vh: innerHeight, n: cands.length, url: location.href
};`);
}

/* a pass needs evidence: a token, or the page moving off the url the click was
   fired on. testing the pathname against /protect|verify/ was false on
   /sign-up, so the old version returned true straight after every click. */
const suChallengePassed = (sid, before) => suEval(sid, `
const tok = document.querySelector('input[name="cf-turnstile-response"],textarea[name="cf-turnstile-response"]');
if (tok && tok.value && tok.value.length > 10) return true;
if (location.href !== ${JSON.stringify(before)}) return true;
if (/verified|success|you.re in|migration/i.test(document.body.innerText)) return true;
return false;`).catch(() => false);

async function suSolveChallenge(sid) {
if (FR.vh < 600 || FR.vw < 900) await setViewport(1280, 1000).catch(() => {});
const w = await suFindChallenge(sid);
if (!w) return "none";
suLog("challenge " + w.tag + (w.wide ? " (container)" : "") + " " + (w.cls || "-") + " " + w.w + "x" + w.h + " @" + w.left + "," + w.top + " of " + w.vw + "x" + w.vh + " cands=" + w.n, "w");
const cx = w.left + Math.round(w.w / 2), cy = w.top + Math.round(w.h / 2);
for (const [dx, dy] of [[0, 0], [3, 0], [0, 4]]) {
await suClickAt(sid, cx + dx, cy + dy);
await sleep(1400);
if (await suChallengePassed(sid, w.url)) { suLog("challenge passed", "s"); return "passed"; }
}
return "clicked";
}

/* react to whatever the page shows. the client is already signed out and wiped
before this runs, so a form that appears is a form we have to fill — the cookie
shortcut only fires when a session actually exists, which is the check that was
missing (a sessionless form satisfied the old gate and got handed straight back). */
async function suDrive(ven, tuta, baseline, alias, opts) {
let codeAt = 0, ts = 0, submits = 0, lastSubmit = 0, nameSet = false, lastDump = Date.now();
let retries = 0, lastRetry = 0, lastPoll = 0, offsite = 0, badCodes = 0, refilled = 0, resends = 0;
let blankAt = 0, blankTries = 0, protectAt = 0, nudges = 0, tries = 0;
let submittedAt = Date.now();
let manual = !!opts.manual;
let end = Date.now() + (manual ? 600000 : 420000);
if (manual) suLog("manual mode — clear the check in the pane, the loop keeps watching");

while (Date.now() < end) {
if (SU.abort) throw new Error("aborted");
/* the page navigates exactly when the signup succeeds and an evaluate during
   that throws a bare "Uncaught". retry rather than dying. */
let s = null;
for (let k = 0; k < 4 && !s; k++) {
try { s = await suStateOf(ven); } catch (e) { await sleep(600); }
}
if (!s) { await sleep(900); continue; }
if (REJECT_TEXT.test(s.txt)) throw new Error("venice says: " + s.txt.slice(0, 200));

/* a session means the signup finished. take the cookie before the protect or
   code branches get another turn at nudging the page. */
/* a live session is the finish line. retry the grab — the first evaluate can
   land while the app is still moving to /sign-up-migration. */
if (s.session && !s.code) {
for (let k = 0; k < 8; k++) {
const c0 = await suCookie(ven).catch(() => null);
if (c0) {
const p = await vProbeCookie(c0);
if (!p.err) { suLog("session is live and exchanges — taking it", "s"); return c0; }
}
await sleep(1200);
}
suLog("session is live but the cookie would not exchange", "w");
}

if (CODE_BAD.test(s.txt) && codeAt) {
badCodes++;
suLog("code rejected (" + badCodes + ") — asking for a new one", "w");
codeAt = 0;
if (badCodes >= 4) throw new Error("four codes rejected — venice keeps refusing them");
if (resends < 2) {
resends++;
const hit = await suClickText(ven, /resend|send a new code|send again|new code|get a new/i);
suLog(hit ? "clicked resend (" + hit + ")" : "no resend control found", hit ? "" : "w");
if (hit) submittedAt = Date.now();
}
await sleep(2400);
continue;
}

if (s.offsite) {
offsite++;
if (offsite > 6) throw new Error("kept landing on an offsite oauth host");
suLog("offsite: " + s.url.slice(0, 60) + " — back to signup", "w");
await CH.cdp.send("Page.navigate", { url: SIGNUP_URL }, ven).catch(() => {});
await sleep(3800);
continue;
}

/* the challenge can land before the code step or after it. either way the card
   comes back with fields, so the same fill -> solve -> submit path handles it.
   only nudge the page when there is nothing to type into. */
const protect = /protect-check|Verification didn.t complete/i.test(s.url + " " + s.txt);
if (protect && SU.stage !== "protect-check") {
const tid = CH.sessions.get(ven) && CH.sessions.get(ven).targetId;
if (tid) await setActive(tid).catch(() => {});
suStage("protect-check");
}
if (!protect) protectAt = 0;

if (protect) {
const failed = /Verification didn.t complete/i.test(s.txt);

/* the widget is usually the only thing on this card and it lands after the code
   as often as before it. not gated on a selector, so a bad detection cannot
   skip it — the finder reports what it saw either way. */
/* the widget is usually the only thing on this card and it paints late. keep
   looking, click the moment it exists, and never share the pre-code budget. */
/* the widget paints late and may never show at all — a managed challenge
   clears silently. cap the attempts low and let the page move on. */
if (!s.token) {
if (tries < 8) {
const r = await suSolveChallenge(ven);
if (r === "passed") { await sleep(1400); continue; }
tries++;
await sleep(1300);
continue;
}
if (!protectAt) protectAt = Date.now();
if (Date.now() - protectAt > 10000) {
suLog("no token after " + tries + " attempt(s) — letting the page settle", "w");
await sleep(1500);
continue;
}
await sleep(1200);
continue;
}
if (s.token && !s.fields && nudges < 10) {
nudges++;
suLog("challenge looks solved — nudging the page (" + nudges + "/10)", "w");
await suClickText(ven, /verify|continue|try again|retry/i);
await sleep(2500);
continue;
}

if (manual) {
if (s.hasEmail && s.emailVal !== alias && refilled < 6) { refilled++; if (await suFill(ven, EMAIL_SEL, alias)) suLog("refilled the alias after a reset", "w"); }
if (s.hasPw && s.pwEmpty) { if (await suFill(ven, "input[type=password]", genPass())) suLog("refilled a password", "w"); }
if (s.hasEmail && s.hasPw && !s.code && s.emailVal === alias && !s.pwEmpty && Date.now() - lastSubmit > 8000 && submits < 25) {
submits++; lastSubmit = Date.now(); submittedAt = Date.now();
await suFocus(ven, "input[type=password]").catch(() => {});
await suEnter(ven);
suLog("resubmitted");
await sleep(3800);
continue;
}
if (Date.now() - lastDump > 20000) { lastDump = Date.now(); suLog("manual: " + s.txt.slice(0, 110)); }
await sleep(1800);
continue;
}
if (!s.fields) {
if (failed && retries < 6 && Date.now() - lastRetry > 30000) {
retries++; lastRetry = Date.now();
const tid = CH.sessions.get(ven) && CH.sessions.get(ven).targetId;
if (tid) await setActive(tid).catch(() => {});
const hit = await suClickText(ven, /try again|retry|verify/i);
if (!hit) await suClickAt(ven, 300, 380);
suLog("protect retry " + retries + "/6" + (hit ? "" : " (body click)"), "w");
await sleep(3500);
continue;
}
if (failed && retries >= 6) {
manual = true;
end = Date.now() + 600000;
const tid = CH.sessions.get(ven) && CH.sessions.get(ven).targetId;
if (tid) await setActive(tid).catch(() => {});
suLog("!! the check will not clear itself — take over in the pane", "e");
suLog("   click Try again, then whatever it asks. the loop grabs the cookie the moment it exists.");
continue;
}
if (!failed && Date.now() - lastPoll > 15000) { lastPoll = Date.now(); await suClickText(ven, /verify|continue|try again/i); }
await sleep(1200);
continue;
}
if (!protectAt) { protectAt = Date.now(); suLog("card is back with fields — refilling, solving, resubmitting", "w"); }
}

if (s.heading && !s.fields && !s.code && !s.turnstile) {
if (!blankAt) { blankAt = Date.now(); suLog("card rendered but no form — client still pinned", "w"); }
if (Date.now() - blankAt > 12000) {
suBlankEvidence();
if (blankTries >= 3) throw new Error("signup form never mounted after " + blankTries + " reset(s) — see the lines above");
blankTries++;
blankAt = Date.now();
suLog("sign-out, wipe and reload (" + blankTries + "/3)", "w");
await suResetClient(ven);
await CH.cdp.send("Page.navigate", { url: SIGNUP_URL + "?r=" + Date.now() }, ven).catch(() => {});
await sleep(3000);
continue;
}
} else blankAt = 0;

if (s.session && s.fields && !s.code) {
const c0 = await suCookie(ven);
if (c0) {
const p = await vProbeCookie(c0);
if (!p.err) { suLog("existing session exchanges — taking it"); return c0; }
suLog("session cookie did not exchange (" + p.err + ") — filling instead", "w");
}
}

/* the field has to hold THIS cycle's alias. chrome autofill leaves the previous
   one there, and a submit with a stale address mails a code nobody watches. */
if (s.hasEmail && s.emailVal !== alias) {
const ok = await suFill(ven, EMAIL_SEL, alias).catch(() => false);
suLog(ok ? "email set: " + alias : "email field would not take the alias", ok ? "s" : "e");
await sleep(450);
continue;
}
if (s.hasPw && s.pwEmpty) {
const ok = await suFill(ven, "input[type=password]", genPass()).catch(() => false);
suLog(ok ? "password filled" : "password field would not take a value", ok ? "s" : "e");
await sleep(450);
continue;
}

/* the challenge gates the submit: without a token venice takes the form, mails
   a code, then rejects it with "Verification didn't complete" */
/* the widget may or may not be on the form. click it when it is, fall through
   to the submit when it is not — a none result costs no budget, so nothing gets
   burned while there is nothing to click. */
if (!s.token && !s.code) {
const r = await suSolveChallenge(ven);
if (r === "passed") { await sleep(700); continue; }
if (r === "clicked") { tries++; await sleep(900); continue; }
}

if (s.code && Date.now() - codeAt > 25000) {
suStage("waiting for the code");
const tTid = CH.sessions.get(tuta) && CH.sessions.get(tuta).targetId;
if (tTid) await setActive(tTid).catch(() => {});
const c = await suFreshCode(tuta, baseline, submittedAt, alias);
const vTid = CH.sessions.get(ven) && CH.sessions.get(ven).targetId;
if (vTid) await setActive(vTid).catch(() => {});
suStage("signing up");
suLog("code: " + c);
await suFill(ven, CODE_SEL, c);
await suEnter(ven);
codeAt = Date.now();
continue;
}

if (!s.code && !s.hasPw && !s.hasEmail && !nameSet) {
const got = await suEval(ven, `
const el = [...document.querySelectorAll(${JSON.stringify(TEXT_SEL)})].find(e => e.offsetParent !== null && !e.value);
if (!el) return false;
el.focus();
return true;`);
if (got) { await suType(ven, "Nru"); await suEnter(ven); nameSet = true; suLog("filled a name step"); await sleep(1100); continue; }
}

if (s.hasEmail && s.hasPw && !s.code && s.emailVal === alias && !s.pwEmpty && (!s.turnstile || s.token || tries >= 12) && submits < 25 && Date.now() - lastSubmit > 4000) {
submits++; lastSubmit = Date.now(); submittedAt = Date.now();
await suFocus(ven, "input[type=password]").catch(() => {});
await suEnter(ven);
suLog("submitted #" + submits + " (enter)");
await sleep(2300);
if (submits > 1) {
const label = await suClickText(ven, /^(continue|next|sign ?up|create account|get started|submit)$/i);
if (label) suLog("also clicked: " + label);
await sleep(2300);
}
continue;
}

if (Date.now() - lastDump > 15000) {
lastDump = Date.now();
suLog("state: " + s.url.slice(0, 80) + " | fields=" + s.fields + " token=" + s.token + " | " + s.txt.slice(0, 100));
}
await sleep(1200);
}
throw new Error(manual ? "manual window expired" : "signup did not complete in 420s");
}

async function suOne(opts = {}) {
if (!SU.config.aliasDomain) throw new Error("set the alias domain in the signup panel first");
if (!SU.config.tutaUser || !SU.config.tutaPass) throw new Error("set the tuta credentials in the signup panel first");
if (!CH.running || !CH.cdp) await chromeStart();

suStage("opening tuta");
const tuta = await suOpenTuta();
await suTutaReady(tuta);
const baseline = await suRowKeys(tuta);
suLog("baseline holds " + baseline.size + " existing code(s)");

const alias = await suNewAlias();
SU.alias = alias;
suLog("alias: " + alias);

suStage("opening signup");
const venTarget = await newTarget("about:blank");
const ven = sidOf(venTarget);
netInstall(venTarget);

/* the stage pane is often ~330px tall and the protect card is taller, so the
   widget sits below the fold and coordinate clicks miss it. */
await setViewport(1280, 1000).catch(() => {});

await CH.cdp.send("Page.navigate", { url: SIGNUP_URL }, ven).catch(() => {});
await suWait(ven, "!!window.Clerk", 15000, "clerk to load").catch(() => false);

/* sign out and wipe before the form is loaded. doing it after a failed mount
   leaves the driver staring at the shell and costs a 15s stall every cycle. */
suStage("resetting the clerk client");
await suResetClient(ven);
suLog("client signed out and wiped");

await CH.cdp.send("Page.navigate", { url: SIGNUP_URL + "?fresh=" + Date.now() }, ven).catch(() => {});
suStage("loading signup");
const early = await suWait(ven, "document.body && document.body.innerText.length > 60", 20000, "the signup page to paint").catch(() => false);
if (!early) suLog("page is slow to paint — driving anyway", "w");
await sleep(600);
await suClickText(ven, /^(accept|accept all|allow all|got it|agree|ok)$/i).catch(() => {});

let mounted = await suWait(ven, "document.querySelector('input:not([type=hidden]),button[type=submit]')", 25000, "the signup form to mount").catch(() => false);
if (!mounted) {
  suLog("form did not mount — hard reset and one more try", "w");
  await suResetClient(ven);
  await CH.cdp.send("Page.navigate", { url: SIGNUP_URL + "?fresh=" + Date.now() }, ven).catch(() => {});
  await sleep(3000);
  mounted = await suWait(ven, "document.querySelector('input:not([type=hidden]),button[type=submit]')", 20000, "the signup form after a hard reset").catch(() => false);
  if (!mounted) {
    const cl = await suEval(ven, "return !!(window.Clerk || window.clerk)").catch(() => false);
    suBlankEvidence();
    throw new Error("signup form never mounted (clerk " + (cl ? "present" : "absent") + ") — see the lines above");
  }
}
suLog("signup form is up", "s");

suStage("signing up");
const cookie = await suDrive(ven, tuta, baseline, alias, opts);
const acct = await vAddCookie(cookie, alias);
await suResetClient(ven);
await CH.cdp.send("Page.navigate", { url: SIGNUP_URL }, ven).catch(() => {});
suLog("ADDED " + (acct.label || acct.id) + " — " + acct.remaining + " left", "s");
return { id: acct.id, label: acct.label, remaining: acct.remaining, resetAt: acct.resetAt };
}

async function suBatch(count, minDelay, maxDelay) {
const total = Math.max(1, Math.min(20, Number(count) || 1));
const lo = Math.max(5, Number(minDelay) || 60) * 1000;
const hi = Math.max(lo, (Number(maxDelay) || 120) * 1000);
let added = 0;
SU.batch = { mode: "count", total, done: 0, added: 0, target: total, made: 0, fails: 0 };
for (let i = 1; i <= total; i++) {
if (SU.abort) break;
SU.batch.done = i;
suLog("=== cycle " + i + "/" + total + " ===");
try { await suOne(); added++; SU.batch.added = added; SU.batch.made = added; }
catch (e) { SU.lastError = e.message; SU.batch.fails++; suLog("cycle " + i + " failed: " + e.message, "e"); suBlankEvidence(); }
if (i < total && !SU.abort) {
const w = lo + Math.random() * (hi - lo);
suLog("pacing " + Math.round(w / 1000) + "s");
await sleep(w);
}
}
suLog("batch done: " + added + " of " + total + " added", added ? "s" : "w");
SU.batch = null;
}

/* POOL filler — keep cycling until the pool actually holds the target number of
live accounts. one failure does not end it; three in a row does. named
suFillPool because suFill above is already the form-field filler. */
async function suFillPool(target, minDelay, maxDelay) {
const want = Math.max(1, Math.min(50, Number(target) || 1));
const lo = Math.max(5, Number(minDelay) || 60) * 1000;
const hi = Math.max(lo, (Number(maxDelay) || 120) * 1000);
const cap = want + 8;
let made = 0, fails = 0, tries = 0;
const readyNow = () => vReady().filter(a => a.kind === "clerk").length;
SU.batch = { mode: "fill", target: want, made: 0, fails: 0 };
suLog("filling pool to " + want + " live account(s)");

for (;;) {
if (SU.abort) { suLog("stopped", "w"); break; }
const ready = readyNow();
if (ready >= want) { suLog("pool holds " + ready + "/" + want + " — target met", "s"); break; }
if (tries >= cap) { suLog("gave up after " + tries + " attempt(s) — pool " + ready + "/" + want, "w"); break; }
tries++;
suLog("=== attempt " + tries + " · pool " + ready + "/" + want + " ===");
try {
await suOne();
made++; fails = 0;
SU.batch.made = made;
SU.batch.fails = 0;
} catch (e) {
fails++;
SU.batch.fails = fails;
SU.lastError = e.message;
suLog("cycle failed: " + e.message, "e");
suBlankEvidence();
if (fails >= 3) { suLog("three failures in a row — stopping", "e"); break; }
}
if (readyNow() >= want) continue;
if (SU.abort) break;
const w = lo + Math.random() * (hi - lo);
suLog("pacing " + Math.round(w / 1000) + "s");
for (let waited = 0; waited < w; waited += 1000) {
if (SU.abort) break;
await sleep(Math.min(1000, w - waited));
}
}
const end = readyNow();
suLog("fill finished: " + made + " added, " + fails + " failed, pool " + end + "/" + want, end >= want ? "s" : "w");
SU.batch = null;
}

function suKick(opts, count, minDelay, maxDelay) {
if (SU.running) throw new Error("a signup is already running");
SU.running = true;
SU.abort = false;
SU.lastError = "";
SU.job++;
const job = SU.job;
suStage("starting");
(async () => {
try {
if (opts && opts.target) await suFillPool(opts.target, minDelay, maxDelay);
else if (count) await suBatch(count, minDelay, maxDelay);
else await suOne(opts);
} catch (e) {
SU.lastError = e.message;
suLog("FAIL: " + e.message, "e");
suBlankEvidence();
} finally {
if (job === SU.job) { SU.running = false; SU.batch = null; suStage(SU.lastError ? "failed" : "idle"); }
}
})();
}

/* ------------------------------------------------------------------ signup diag */
async function egressIp() {
try {
const r = await fetch("https://api.ipify.org?format=json", { signal: AbortSignal.timeout(6000) });
const j = await r.json();
return j.ip || "unknown";
} catch { return "unknown"; }
}

async function signupDiag() {
/* CH.tabs is a cache and can be empty or stale; fall back to a live target list
   so the bundle still carries the page html and the recorder */
let venTarget = CH.tabs.find(t => /venice\.ai/.test(t.url))?.id || null;
if (!venTarget && CH.cdp) {
const live = await CH.cdp.send("Target.getTargets").catch(() => ({ targetInfos: [] }));
const hit = (live.targetInfos || []).find(t => t.type === "page" && /venice\.ai/.test(t.url));
venTarget = hit ? hit.targetId : null;
}
const venSid = venTarget ? (sidOf(venTarget) || await attach(venTarget).catch(() => null)) : null;
let tab = {};
if (venSid) {
const url = await CH.cdp.send("Runtime.evaluate", { expression: "location.href", returnByValue: true }, venSid).catch(() => ({}));
const title = await CH.cdp.send("Runtime.evaluate", { expression: "document.title", returnByValue: true }, venSid).catch(() => ({}));
const html = await CH.cdp.send("Runtime.evaluate", { expression: "document.documentElement.outerHTML", returnByValue: true }, venSid).catch(() => ({}));
const clerk = await CH.cdp.send("Runtime.evaluate", {
expression: "JSON.stringify([...document.querySelectorAll('script[src]')].map(s => s.src).filter(s => /clerk/i.test(s)))",
returnByValue: true
}, venSid).catch(() => ({}));
const sess = await CH.cdp.send("Runtime.evaluate", { expression: "!!(window.Clerk && window.Clerk.session)", returnByValue: true }, venSid).catch(() => ({}));
const body = String(html.result?.value || "");
tab = {
url: url.result?.value || "",
title: title.result?.value || "",
session: sess.result?.value === true,
clerkScripts: clerk.result?.value || "(none seen)",
html: body.slice(0, 24000)
};
}
return {
at: Date.now(),
egress: await egressIp(),
state: suState(),
chrome: {
running: CH.running, mode: "headful", display: CH.display, displayReady: CH.displayReady,
tabs: CH.tabs.length, active: CH.active, viewport: { w: FR.vw, h: FR.vh }, quality: CH.quality,
proxy: CH.proxy
},
venice: {
accounts: vState.accounts.length,
ready: vReady().length,
transport: ciPick() || "not installed",
lastError: vState.lastError
},
veniceTab: tab,
net: NET.net.slice(-120),
log: SU.log.slice(-200)
};
}

/* ------------------------------------------------------------------ tor over vnc */
const XT = ":98";
const TOR_DIR = path.join(DATA, "tor-browser");
const TOR_HOME = path.join(DATA, "tor-home");
const TOR_PROFILE = path.join(TOR_HOME, "profile");
const NOVNC_DIRS = ["/usr/share/novnc", "/usr/share/webapps/novnc", "/opt/novnc"];
const NOVNC = NOVNC_DIRS.find(d => fs.existsSync(path.join(d, "core", "rfb.js"))) || null;
const MIME = { ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".html": "text/html; charset=utf-8", ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png", ".gif": "image/gif", ".ico": "image/x-icon", ".woff2": "font/woff2", ".map": "application/json" };

const TOR = { proc: null, vnc: null, ws: null, running: false, status: "idle", error: "", log: [], clients: new Set(), poll: null, socks: false };

/* tor-launcher owns the bootstrap. no TOR_SKIP_LAUNCH — that was the bug: it told
the browser an external tor already existed, so nothing ever connected. */
const TOR_PREFS = `user_pref("extensions.torlauncher.prompt_at_startup", false); user_pref("extensions.torlauncher.quickstart", true); user_pref("browser.aboutwelcome.enabled", false); user_pref("browser.startup.page", 1); user_pref("browser.startup.homepage", "about:tor"); user_pref("browser.newtabpage.enabled", false); user_pref("datareporting.policy.dataSubmissionEnabled", false); user_pref("toolkit.telemetry.reportingpolicy.firstRun", false); user_pref("browser.shell.checkDefaultBrowser", false); user_pref("intl.language_notification.shown", true); user_pref("browser.safebrowsing.update.enabled", false); `;

const torBin = () => path.join(TOR_DIR, "Browser", "start-tor-browser");
const torInstalled = () => fs.existsSync(torBin());
const has = b => spawnSync("which", [b], { encoding: "utf8" }).status === 0;

function torDeps() {
return {
Xvfb: has("Xvfb"),
x11vnc: has("x11vnc"),
websockify: has("websockify") || has("websockify.py"),
novnc: !!NOVNC,
ws: !!WSMod,
browser: torInstalled()
};
}
function torLog(msg) {
const line = new Date().toLocaleTimeString() + " " + msg;
TOR.log.push(line);
if (TOR.log.length > 300) TOR.log.shift();
for (const c of TOR.clients) { try { c.write("data: " + JSON.stringify({ t: "log", line }) + "\n\n"); } catch {} }
}
function torBroadcastState() {
const s = JSON.stringify({ t: "state", status: TOR.status, error: TOR.error, running: TOR.running, socks: TOR.socks });
for (const c of TOR.clients) { try { c.write(s + "\n\n"); } catch {} }
}
const killPattern = p => { try { spawnSync("pkill", ["-f", p]); } catch {} };

function tcpOpen(port) {
return new Promise(ok => {
const s = net.connect(port, "127.0.0.1");
const done = v => { try { s.destroy(); } catch {} ok(v); };
s.setTimeout(600, () => done(false));
s.on("connect", () => done(true));
s.on("error", () => done(false));
});
}

/* the socket file outlives a dead Xvfb, so its presence proves nothing —
only a real round-trip to the server does */
function displayAlive(d) {
if (!displayLive(d)) return Promise.resolve(false);
return new Promise(ok => {
const r = spawnSync("xdpyinfo", ["-display", d], { encoding: "utf8", timeout: 4000 });
if (r.error || r.status === null) return ok(true);
ok(r.status === 0);
});
}

async function waitPortFree(port, ms) {
const end = Date.now() + ms;
while (Date.now() < end) {
if (!(await tcpOpen(port))) return true;
await sleep(120);
}
return !(await tcpOpen(port));
}

/* most capable first. -randr is not supported by every x11vnc build, so a
failure downgrades to a plain viewer instead of killing the whole start. */
const VNC_VARIANTS = [
["-randr", "-noxdamage", "-norc", "-auth", "guess"],
["-noxdamage", "-norc", "-auth", "guess"],
["-norc", "-auth", "guess"],
["-norc"]
];

/* always rebuild :98 from zero. never trust what is already there. */
async function freshDisplay() {
killPattern("Xvfb " + XT);
await sleep(250);
try { fs.unlinkSync("/tmp/.X11-unix/X98"); } catch {}
try { fs.unlinkSync("/tmp/.X98-lock"); } catch {}
if (spawnSync("which", ["Xvfb"], { encoding: "utf8" }).status !== 0) throw new Error("Xvfb not installed — run scripts/tor-setup.sh");
spawn("Xvfb", [XT, "-screen", "0", "1440x900x24", "-nolisten", "tcp", "-ac", "+extension", "RANDR"], { detached: true, stdio: "ignore" }).unref();
for (let i = 0; i < 50; i++) {
await sleep(150);
if (await displayAlive(XT)) { torLog("display " + XT + " rebuilt"); return; }
}
throw new Error("display " + XT + " never became usable — something else may be holding it");
}

async function startVnc() {
let tail = "";
for (const extra of VNC_VARIANTS) {
const args = ["-display", XT, "-forever", "-shared", "-nopw", "-localhost", "-rfbport", "5900", "-desktop", "Tor", ...extra];
const p = spawn("x11vnc", args, { stdio: ["ignore", "pipe", "pipe"] });
let out = "", gone = false;
const grab = d => { out += d.toString(); if (out.length > 6000) out = out.slice(-6000); };
p.stdout.on("data", grab);
p.stderr.on("data", grab);
p.on("exit", () => { gone = true; });
for (let i = 0; i < 60; i++) {
await sleep(200);
if (await tcpOpen(5900)) {
TOR.vnc = p;
torLog("vnc listening on 5900 [" + extra.join(" ") + "]");
p.on("exit", () => { if (TOR.vnc === p) { TOR.vnc = null; torLog("x11vnc exited"); } });
return;
}
if (gone) break;
}
tail = out.trim().split("\n").filter(Boolean).slice(-5).join(" | ").slice(0, 400);
torLog("x11vnc failed [" + extra.join(" ") + "]: " + (tail || "exited silently"));
try { p.kill("SIGKILL"); } catch {}
await waitPortFree(5900, 2000);
}
throw new Error("x11vnc never bound 5900 — " + (tail || "no output"));
}

async function startWs() {
const bins = [];
if (has("websockify")) bins.push("websockify");
if (has("websockify.py")) bins.push("websockify.py");
if (!bins.length) throw new Error("websockify not installed — run scripts/tor-setup.sh");
let tail = "";
for (const bin of bins) {
const p = spawn(bin, ["127.0.0.1:6080", "127.0.0.1:5900"], { stdio: ["ignore", "pipe", "pipe"] });
let out = "", gone = false;
const grab = d => { out += d.toString(); if (out.length > 4000) out = out.slice(-4000); };
p.stdout.on("data", grab);
p.stderr.on("data", grab);
p.on("exit", () => { gone = true; });
for (let i = 0; i < 60; i++) {
await sleep(200);
if (await tcpOpen(6080)) {
TOR.ws = p;
torLog("viewer bridge up on 6080 via " + bin);
return;
}
if (gone) break;
}
tail = out.trim().split("\n").filter(Boolean).slice(-5).join(" | ").slice(0, 400);
torLog("websockify failed via " + bin + ": " + (tail || "exited silently"));
try { p.kill("SIGKILL"); } catch {}
await waitPortFree(6080, 2000);
}
throw new Error("websockify never bound 6080 — " + (tail || "no output"));
}

/* real readiness: a SOCKS5 CONNECT only succeeds once a circuit exists */
function socksCheck() {
return new Promise(ok => {
const host = "check.torproject.org";
const s = net.connect(9150, "127.0.0.1");
let stage = 0;
const done = v => { try { s.destroy(); } catch {} ok(v); };
s.setTimeout(7000, () => done(false));
s.on("error", () => done(false));
s.on("connect", () => s.write(Buffer.from([5, 1, 0])));
s.on("data", d => {
if (stage === 0) {
if (d[0] !== 5 || d[1] !== 0) return done(false);
stage = 1;
const b = Buffer.alloc(7 + host.length);
b[0] = 5; b[1] = 1; b[2] = 0; b[3] = 3; b[4] = host.length;
Buffer.from(host).copy(b, 5);
b[5 + host.length] = 0x01;
b[6 + host.length] = 0xBB;
s.write(b);
} else if (stage === 1) {
done(d[1] === 0);
}
});
});
}

function watchBootstrap() {
if (TOR.poll) clearInterval(TOR.poll);
let tries = 0;
TOR.poll = setInterval(async () => {
tries++;
if (!TOR.running) { clearInterval(TOR.poll); TOR.poll = null; return; }
if (await socksCheck()) {
TOR.socks = true;
TOR.status = "running";
torLog("tor circuit is up — routing");
torBroadcastState();
clearInterval(TOR.poll);
TOR.poll = null;
return;
}
if (tries > 60) {
torLog("tor did not bootstrap in 90s — outbound Tor may be blocked");
clearInterval(TOR.poll);
TOR.poll = null;
}
}, 1500);
}

async function torStart() {
if (TOR.running) return { ok: true };
const deps = torDeps();
const missing = Object.entries(deps).filter(([, v]) => !v).map(([k]) => k);
if (missing.length) throw new Error("missing: " + missing.join(", ") + " — run scripts/tor-setup.sh");

TOR.error = "";
TOR.socks = false;
TOR.status = "starting";
torBroadcastState();
torLog("starting");

try {
killPattern("x11vnc -display " + XT);
killPattern("x11vnc -rfbport 5900");
killPattern("websockify 127.0.0.1:6080");
if (!(await waitPortFree(5900, 5000))) torLog("warning: 5900 still busy after 5s");
if (!(await waitPortFree(6080, 5000))) torLog("warning: 6080 still busy after 5s");

await freshDisplay();

fs.mkdirSync(TOR_PROFILE, { recursive: true });
await fsp.writeFile(path.join(TOR_PROFILE, "user.js"), TOR_PREFS);

const env = { ...process.env, HOME: TOR_HOME, DISPLAY: XT };
if (AS_ROOT) env.MOZ_DISABLE_CONTENT_SANDBOX = "1";
delete env.TOR_SKIP_LAUNCH;

TOR.proc = spawn(torBin(), ["--display", XT, "--", "-profile", TOR_PROFILE, "-no-remote"], {
  env, detached: true, stdio: ["ignore", "pipe", "pipe"]
});
TOR.proc.stdout.on("data", d => torLog("[browser] " + d.toString().trim().slice(0, 200)));
TOR.proc.stderr.on("data", d => { const s = d.toString().trim(); if (s) torLog("[browser] " + s.slice(0, 200)); });
TOR.proc.on("exit", code => {
  torLog("browser exited (" + code + ")");
  torStop(true).catch(() => {});
});
torLog("browser launched — tor-launcher is bootstrapping");

await startVnc();
await startWs();
torLog("viewer bridge ready — connect the pane");

TOR.running = true;
TOR.status = "booting";
torBroadcastState();
watchBootstrap();
return { ok: true };
} catch (e) {
TOR.error = e.message;
TOR.status = "failed";
torBroadcastState();
torLog("failed: " + e.message);
await torStop(true).catch(() => {});
throw e;
}
}

async function torStop(quiet) {
if (TOR.poll) { clearInterval(TOR.poll); TOR.poll = null; }
if (!quiet) { TOR.status = "stopping"; torBroadcastState(); }
for (const p of [TOR.ws, TOR.vnc, TOR.proc]) {
if (p && p.pid) { try { process.kill(-p.pid, "SIGTERM"); } catch { try { p.kill("SIGTERM"); } catch {} } }
}
TOR.ws = null; TOR.vnc = null; TOR.proc = null;
killPattern("websockify 127.0.0.1:6080");
killPattern("x11vnc -display " + XT);
killPattern("x11vnc -rfbport 5900");
killPattern("tor-browser/Browser/firefox");
killPattern("tor-browser/Browser/TorBrowser/Tor/tor");
TOR.running = false;
TOR.socks = false;
if (!quiet) { TOR.status = "idle"; torLog("stopped"); torBroadcastState(); }
}

/* ------------------------------------------------------------------ router */
const server = http.createServer(async (req, res) => {
const u = new URL(req.url, "http://" + (req.headers.host || "localhost"));
const p = u.pathname;
const m = req.method;

if (m === "OPTIONS") {
res.writeHead(204, { "access-control-allow-origin": "*", "access-control-allow-headers": "content-type,x-mr-cookie", "access-control-allow-methods": "GET,POST,DELETE,OPTIONS" });
return res.end();
}

try {
if (p === "/" || p === "/index.html") {
const html = await fsp.readFile(INDEX);
res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
return res.end(html);
}
if (p === "/fetch") return await handleFetch(req, res, u);
if (p === "/api/probe") {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "*");
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
  let bd = "";
  req.on("data", (c) => { bd += c; if (bd.length > 200000) req.destroy(); });
  req.on("end", () => {
    try { const o = JSON.parse(bd); o.at = Date.now(); LAST_PROBE = o; PROBE_HITS++; } catch (e) {}
    return json(res, 200, { ok: true });
  });
  return;
}
if (p === "/api/diag") return json(res, 200, { build: BUILD_ID, hits: PROBE_HITS, last: LAST_PROBE });
if (p === "/api/version") return json(res, 200, { version: "7.9", build: BUILD_ID });

if (p === "/vnc/ws") return json(res, 426, { error: "upgrade required" });
if (p.startsWith("/vnc/")) {
  if (!NOVNC) return json(res, 503, { error: "noVNC not installed — run scripts/tor-setup.sh" });
  const rel = decodeURIComponent(p.slice(5));
  const full = path.normalize(path.join(NOVNC, rel));
  if (!full.startsWith(NOVNC)) return json(res, 403, { error: "outside" });
  const buf = await fsp.readFile(full).catch(() => null);
  if (!buf) return json(res, 404, { error: "not found" });
  res.writeHead(200, { "content-type": MIME[path.extname(full).toLowerCase()] || "application/octet-stream", "cache-control": "no-cache" });
  return res.end(buf);
}

if (p === "/api/tor/state") {
  return json(res, 200, { running: TOR.running, status: TOR.status, error: TOR.error, socks: TOR.socks, deps: torDeps(), log: TOR.log.slice(-80) });
}
if (p === "/api/tor/status") {
  return json(res, 200, { running: TOR.running, status: TOR.status, error: TOR.error, socks: TOR.socks });
}
if (p === "/api/tor/start" && m === "POST") return json(res, 200, await torStart());
if (p === "/api/tor/stop" && m === "POST") { await torStop(false); return json(res, 200, { ok: true }); }
if (p === "/api/tor/log") {
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", connection: "keep-alive" });
  res.write("retry: 1500\n\n");
  TOR.clients.add(res);
  res.write("data: " + JSON.stringify({ t: "state", status: TOR.status, error: TOR.error, running: TOR.running, socks: TOR.socks }) + "\n\n");
  for (const line of TOR.log.slice(-60)) res.write("data: " + JSON.stringify({ t: "log", line }) + "\n\n");
  const ping = setInterval(() => { try { res.write(": ping\n\n"); } catch {} }, 15000);
  req.on("close", () => { clearInterval(ping); TOR.clients.delete(res); });
  return;
}

if (p === "/api/pads" && m === "GET") return await padList(res);
const padM = /^\/api\/pads\/([\w-]{1,60})$/.exec(p);
if (padM) {
  if (m === "GET") return await padGet(res, padM[1]);
  if (m === "POST") return await padPut(req, res, padM[1]);
  if (m === "DELETE") { await fsp.rm(padPath(padM[1]), { force: true }); return json(res, 200, { ok: true }); }
}
if (p === "/api/pad") {
  if (m === "GET") return await padGet(res, "default");
  if (m === "POST") return await padPut(req, res, "default");
}

if (p === "/api/venice/accounts") {
  if (m === "GET") {
    vRevive();
    vRefreshLimits(2).catch(() => {});
    return json(res, 200, {
      accounts: vState.accounts.map(({ jwt, ...a }) => a),
      limit: VLIMIT,
      lastError: vState.lastError
    });
  }
  if (m === "POST") {
    const b = parseJson(await readBody(req));
    const raw = (b.cookie || b.key || "").trim();
    if (!raw) return json(res, 400, { error: "cookie or key required" });
    const isClerk = !!b.cookie || (/^eyJ[\w-]*\.[\w-]*\.[\w-]*$/.test(raw) && raw.length > 120);
    if (isClerk) {
      if (b.check) {
        const probe = await vProbeCookie(raw);
        if (probe.err) return json(res, 400, { error: probe.err });
        return json(res, 200, { check: true, remaining: probe.remaining, resetAt: probe.resetAt });
      }
      try {
        const acct = await vAddCookie(raw, b.label);
        const { jwt, ...out } = acct;
        return json(res, 200, { account: out });
      } catch (e) {
        return json(res, 400, { error: "cookie rejected: " + e.message });
      }
    }
    const acct = { id: crypto.randomBytes(4).toString("hex"), kind: "key", key: raw, label: (b.label || "").trim() || "key " + raw.slice(0, 6), sentToday: 0, day: vToday(), limit: VLIMIT, lastUsed: null, dead: false, exhausted: false };
    vState.accounts.push(acct); vState.lastError = null; await vSave();
    return json(res, 200, { account: acct });
  }
}
const vDel = /^\/api\/venice\/accounts\/([\w-]+)$/.exec(p);
if (vDel && m === "DELETE") {
  vState.accounts = vState.accounts.filter(a => a.id !== vDel[1]);
  await vSave();
  return json(res, 200, { ok: true });
}
const vLim = /^\/api\/venice\/limits\/([\w-]+)$/.exec(p);
if (vLim && m === "POST") {
  const a = vState.accounts.find(x => x.id === vLim[1]);
  if (!a) return json(res, 404, { error: "unknown account" });
  let lim = null;
  try { a.jwt = vJwt(a); lim = await vLimits(a); } catch (e) { return json(res, 502, { error: e.message }); }
  a.jwt = null;
  if (!lim) return json(res, 502, { error: "rate-limits refused" });
  a.remaining = lim.remaining; a.resetAt = lim.resetAt; a.checkedAt = Date.now();
  a.exhausted = lim.remaining === 0;
  await vSave();
  return json(res, 200, { remaining: a.remaining, resetAt: a.resetAt });
}
if (p === "/api/venice/provision" && m === "POST") {
  const b = parseJson(await readBody(req));
  return json(res, 200, await vProvision(Math.max(1, Math.min(10, Number(b.want) || 1))));
}
if (p === "/api/venice/chat" && m === "POST") return await vChat(req, res);
if (p === "/api/venice/diag") return json(res, 200, {
  accounts: vState.accounts.map(a => ({ id: a.id, kind: a.kind, label: a.label, sentToday: a.sentToday, remaining: a.remaining, resetAt: a.resetAt, dead: a.dead, exhausted: a.exhausted })),
  lastError: vState.lastError,
  transport: ciPick() || "not installed",
  path: process.env.VENICE_CHAT_PATH || "default",
  keysInEnv: (process.env.VENICE_KEYS || "").split(/[,\s]+/).filter(Boolean).length
});

/* signup */
if (p === "/api/signup/config") {
  if (m === "GET") return json(res, 200, suState().config);
  if (m === "POST") {
    const b = parseJson(await readBody(req));
    if (typeof b.aliasDomain === "string") SU.config.aliasDomain = b.aliasDomain.trim().replace(/^@/, "");
    if (typeof b.tutaUser === "string") SU.config.tutaUser = b.tutaUser.trim();
    if (typeof b.tutaPass === "string" && b.tutaPass) SU.config.tutaPass = b.tutaPass;
    await suSave();
    return json(res, 200, suState().config);
  }
}
if (p === "/api/signup/state") return json(res, 200, { ...suState(), log: SU.log.slice(-120) });
if (p === "/api/signup/diag") return json(res, 200, await signupDiag());
if (p === "/api/signup/netclear" && m === "POST") { netClear(); return json(res, 200, { ok: true }); }
if (p === "/api/signup/reset" && m === "POST") {
  if (!CH.cdp) return json(res, 400, { error: "chrome is not running — press boot chrome" });
  const live = await CH.cdp.send("Target.getTargets").catch(() => ({ targetInfos: [] }));
  const hit = (live.targetInfos || []).find(t => t.type === "page" && /venice\.ai/.test(t.url));
  if (!hit) return json(res, 400, { error: "no venice tab open — press open page first" });
  const sid = sidOf(hit.targetId) || await attach(hit.targetId);
  await suResetClient(sid);
  return json(res, 200, { ok: true, detail: "signed out and wiped" });
}
if (p === "/api/signup/start" && m === "POST") {
  const b = parseJson(await readBody(req));
  suKick({ manual: !!b.manual });
  return json(res, 200, { ok: true, state: suState() });
}
if (p === "/api/signup/batch" && m === "POST") {
  const b = parseJson(await readBody(req));
  if (b.target) suKick({ target: +b.target }, null, b.minDelay, b.maxDelay);
  else suKick({}, b.count, b.minDelay, b.maxDelay);
  return json(res, 200, { ok: true, state: suState() });
}
if ((p === "/api/signup/stop" || p === "/api/signup/abort") && m === "POST") {
  SU.abort = true;
  return json(res, 200, { ok: true });
}
if (p === "/api/signup/log") {
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", connection: "keep-alive" });
  if (res.socket && res.socket.setNoDelay) res.socket.setNoDelay(true);
  res.write("retry: 1500\n\n");
  SU.clients.add(res);
  res.write("data: " + JSON.stringify({ t: "state", state: suState() }) + "\n\n");
  for (const l of SU.log.slice(-80)) res.write("data: " + JSON.stringify({ t: "log", ...l }) + "\n\n");
  const ping = setInterval(() => { try { res.write(": ping\n\n"); } catch {} }, 15000);
  req.on("close", () => { clearInterval(ping); SU.clients.delete(res); });
  return;
}
if (p === "/api/signup/smoke" && m === "POST") {
  const a = vReady().find(x => x.kind === "clerk");
  if (!a) return json(res, 503, { error: "no ready clerk account" });
  const fake = { writeHead: (c, h) => { res.writeHead(c, h); }, write: b => res.write(b), end: () => res.end() };
  let out = null;
  try {
    const token = await vMint(a);
    const payload = JSON.stringify(vEnvelope([{ role: "user", content: "reply with the single word: ok" }]));
    out = await vWebChat(a, token, payload, fake, a.id);
  } catch (e) { out = { status: 502, msg: e.message }; }
  if (out === true) return;
  return json(res, (out && out.status) || 502, { error: (out && out.msg) || "smoke failed" });
}

if (p === "/api/chrome/start" && m === "POST") return json(res, 200, await chromeStart());
if (p === "/api/chrome/close" && m === "POST") { await chromeClose(); return json(res, 200, { ok: true }); }
if (p === "/api/chrome/open" && m === "POST") {
  if (!CH.cdp) await chromeStart();
  const b = parseJson(await readBody(req));
  await navTo(b.url);
  return json(res, 200, { ok: true });
}
if (p === "/api/chrome/quality" && m === "POST") {
  const b = parseJson(await readBody(req));
  return json(res, 200, { quality: await setQuality(b.quality) });
}
if (p === "/api/chrome/clerkcookie" && m === "POST") {
  const sid = activeSid();
  if (!sid) return json(res, 400, { error: "no tab — open the signup page in the chrome pane" });
  const b = parseJson(await readBody(req));
  const r = await CH.cdp.send("Network.getCookies", { urls: ["https://clerk.venice.ai"] }, sid).catch(() => ({}));
  const c = (r.cookies || []).find(x => x.name === "__client" && x.value);
  if (!c) return json(res, 404, { error: "no __client cookie on this tab" });
  let acct;
  try { acct = await vAddCookie(c.value, b.label); }
  catch (e) { return json(res, 400, { error: "cookie rejected: " + e.message }); }
  await suClearClerk(sid);
  const { jwt, ...out } = acct;
  return json(res, 200, { account: out });
}

if (p === "/api/chrome/frame") {
  if (req.socket) req.socket.setNoDelay(true);
  const since = Number(u.searchParams.get("since") || 0);
  let done = false;
  const flush = () => {
    if (!FR.buf) {
      res.writeHead(204, { "cache-control": "no-store", "x-frame-seq": String(FR.seq) });
      return res.end();
    }
    res.writeHead(200, {
      "content-type": "image/jpeg",
      "content-length": FR.buf.length,
      "cache-control": "no-store",
      "x-frame-seq": String(FR.seq),
      "x-frame-w": String(FR.meta?.deviceWidth || FR.vw),
      "x-frame-h": String(FR.meta?.deviceHeight || FR.vh)
    });
    res.end(FR.buf);
    ackFrame();
  };
  if (FR.buf && FR.seq > since) return flush();
  let timer = null;
  const wake = () => {
    if (done) return;
    done = true;
    if (timer) clearTimeout(timer);
    FR.waiters.delete(wake);
    flush();
  };
  FR.waiters.add(wake);
  timer = setTimeout(wake, 1400);
  res.on("close", () => { if (timer) clearTimeout(timer); FR.waiters.delete(wake); done = true; });
  return;
}

if (p === "/api/chrome/act" && m === "POST") {
  const sid = activeSid();
  if (!sid) return json(res, 400, { error: "no tab" });
  const b = parseJson(await readBody(req));
  if (b.kind === "hover" || b.kind === "press" || b.kind === "release" || b.kind === "move" || b.kind === "wheel") await mouseEvent(b.kind, b);
  else if (b.kind === "viewport") await setViewport(b.w, b.h);
  else if (b.kind === "char") await typeChar(String(b.text || ""));
  else if (b.kind === "type") await CH.cdp.send("Input.insertText", { text: String(b.text || "") }, sid).catch(() => {});
  else if (b.kind === "key") await sendKey(b.key);
  else if (b.kind === "reload") await CH.cdp.send("Page.reload", {}, sid).catch(() => {});
  else if (b.kind === "back") await CH.cdp.send("Runtime.evaluate", { expression: "history.back()" }, sid).catch(() => {});
  else if (b.kind === "forward") await CH.cdp.send("Runtime.evaluate", { expression: "history.forward()" }, sid).catch(() => {});
  return json(res, 200, { ok: true });
}

if (p === "/api/chrome/tab" && m === "POST") {
  if (!CH.cdp) return json(res, 400, { error: "browser not running" });
  const b = parseJson(await readBody(req));
  if (b.kind === "new") await newTarget("about:blank");
  else if (b.kind === "close" && b.id) {
    await CH.cdp.send("Target.closeTarget", { targetId: b.id }).catch(() => {});
    await sleep(180);
    await broadcastTabs();
    const sid = activeSid();
    if (sid) startCast(sid);
  } else if (b.kind === "activate" && b.id) await setActive(b.id);
  return json(res, 200, { ok: true, tabs: await listTabs(), active: CH.active });
}
if (p === "/api/chrome/cookies" && m === "POST") {
  const sid = activeSid();
  if (!sid) return json(res, 400, { error: "no tab" });
  const b = parseJson(await readBody(req));
  const list = (b.cookies || []).filter(c => c && c.name);
  if (!list.length) return json(res, 400, { error: "no cookies" });
  const cur = await CH.cdp.send("Runtime.evaluate", { expression: "location.href", returnByValue: true }, sid).catch(() => ({}));
  let host = "my.mail.ru";
  try { host = new URL(cur.result?.value || "https://my.mail.ru").hostname; } catch {}
  await CH.cdp.send("Network.setCookies", { cookies: list.map(c => ({ name: c.name, value: c.value, domain: "." + host.replace(/^www\./, ""), path: "/", secure: true, httpOnly: false })) }, sid).catch(() => {});
  return json(res, 200, { added: list.length });
}
if (p === "/api/chrome/save" && m === "POST") return json(res, 200, { rec: await chromeSave() });
if (p === "/api/chrome/state") {
  return json(res, 200, { running: CH.running, mode: "headful", display: CH.display, displayReady: CH.displayReady, tabs: CH.tabs, active: CH.active, downloads: [...CH.downloads.values()], meta: { url: "" }, proxy: CH.proxy, quality: CH.quality, dpr: CH.dpr });
}
if (p === "/api/chrome/proxy" && m === "POST") {
  const b = parseJson(await readBody(req));
  CH.proxy = String(b.proxy || "").trim();
  return json(res, 200, { proxy: CH.proxy, note: "applies on next start" });
}
if (p === "/api/chrome/clear" && m === "POST") {
  for (const d of CH.downloads.values()) { try { await fsp.rm(d.file, { force: true }); } catch {} }
  CH.downloads.clear();
  return json(res, 200, { ok: true });
}
const dlM = /^\/api\/chrome\/dl\/([\w-]+)(\/delete)?$/.exec(p);
if (dlM) {
  const rec = CH.downloads.get(dlM[1]);
  if (!rec) return json(res, 404, { error: "unknown download" });
  if (dlM[2]) {
    await fsp.rm(rec.file, { force: true }).catch(() => {});
    CH.downloads.delete(rec.id);
    return json(res, 200, { ok: true });
  }
  const buf = await fsp.readFile(rec.file).catch(() => null);
  if (!buf) return json(res, 404, { error: "file gone" });
  res.writeHead(200, { "content-type": "application/octet-stream", "content-disposition": 'attachment; filename="' + rec.name.replace(/"/g, "") + '"', "content-length": buf.length });
  return res.end(buf);
}
if (p === "/api/chrome/stream") {
  if (req.socket) req.socket.setNoDelay(true);
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", connection: "keep-alive", "access-control-allow-origin": "*" });
  res.write("retry: 1500\n\n");
  CH.clients.add(res);
  res.write("data: " + JSON.stringify({ t: "meta", url: "", downloads: [...CH.downloads.values()], mode: "headful", display: CH.display, displayReady: CH.displayReady, quality: CH.quality }) + "\n\n");
  res.write("data: " + JSON.stringify({ t: "cur", c: CH.cursor || "default" }) + "\n\n");
  broadcastTabs().catch(() => {});
  const ping = setInterval(() => { try { res.write(": ping\n\n"); } catch {} }, 15000);
  req.on("close", () => { clearInterval(ping); CH.clients.delete(res); });
  return;
}

json(res, 404, { error: "no route " + p });
} catch (e) {
json(res, 500, { error: e.message });
}
});

/* websocket proxy: browser -> us -> websockify. both legs are ws-framed so a
message pipe is all that is needed */
if (WSMod) {
const { WebSocketServer, WebSocket } = WSMod;
const wss = new WebSocketServer({ noServer: true, handleProtocols: () => "binary" });
server.on("upgrade", (req, socket, head) => {
const u = new URL(req.url, "http://x");
if (u.pathname !== "/vnc/ws") { try { socket.destroy(); } catch {} return; }
wss.handleUpgrade(req, socket, head, client => {
if (!TOR.running) { try { client.close(1011, "vnc not running"); } catch {} return; }
const up = new WebSocket("ws://127.0.0.1:6080/websockify", ["binary"]);
const pending = [];
up.on("open", () => { for (const m of pending) up.send(m, { binary: true }); pending.length = 0; });
client.on("message", (data, isBin) => {
if (up.readyState === WebSocket.OPEN) up.send(data, { binary: isBin });
else if (pending.length < 512) pending.push(data);
});
up.on("message", (data, isBin) => { if (client.readyState === WebSocket.OPEN) client.send(data, { binary: isBin }); });
client.on("close", () => { try { up.close(); } catch {} });
up.on("close", () => { try { client.close(); } catch {} });
client.on("error", () => { try { up.close(); } catch {} });
up.on("error", () => { try { client.close(); } catch {} });
});
});
}

process.on("exit", () => { killPattern("websockify 127.0.0.1:6080"); killPattern("x11vnc -display " + XT); });

server.listen(PORT, () => {
console.log("loli finder server on http://localhost:" + PORT);
console.log("build: " + BUILD_ID);
console.log("chrome bin: " + (chromeBin() || "MISSING — install chrome"));
console.log("proxy: " + (CH.proxy || "none"));
console.log("frame quality: " + CH.quality + " dpr: " + CH.dpr);
console.log("tor browser: " + (torInstalled() ? "installed" : "MISSING — run scripts/tor-setup.sh"));
console.log("novnc: " + (NOVNC || "MISSING — run scripts/tor-setup.sh"));
console.log("curl-impersonate: " + (ciPick() || "not installed yet — fetched on first send"));
console.log("venice accounts: " + vState.accounts.length);
console.log("signup alias domain: " + (SU.config.aliasDomain || "unset"));
console.log("running as root: " + AS_ROOT);
});
// --- v7.16 browser surface -------------------------------------------------
// innerHeight 1000 against a 330px window, screen 1280x582, no focus and a
// dead WebGL context is a geometry Cloudflare can flag. Make the numbers
// agree with the real window and keep the page focused.

async function su16Prepare(cdp) {
  await cdp.send('Emulation.setFocusEmulationEnabled', { enabled: true }).catch(() => {});
  const SW = 1366, SH = 768;
  let w = 1280, h = 640;
  const wt = await cdp.send('Browser.getWindowForTarget', {}).catch(() => null);
  const wid = wt && wt.result && wt.result.windowId;
  if (wid) {
    const b = (wt.result && wt.result.bounds) || {};
    if ((b.width || 0) < 1240 || (b.height || 0) < 780) {
      await cdp.send('Browser.setWindowBounds', { windowId: wid, bounds: { width: 1280, height: 830, windowState: 'normal' } }).catch(() => {});
      await su15Sleep(600);
    }
    const b2 = await cdp.send('Browser.getWindowBounds', { windowId: wid }).catch(() => null);
    const bb = (b2 && b2.result && b2.result.bounds) || null;
    if (bb && bb.width) {
      w = Math.min(1280, Math.max(1000, bb.width));
      h = Math.min(640, Math.max(520, (bb.height || 830) - 90));
    }
  }
  await cdp.send('Emulation.setDeviceMetricsOverride', {
    width: w, height: h, deviceScaleFactor: 1, mobile: false,
    screenWidth: SW, screenHeight: SH,
    positionX: 0, positionY: 0,
    screenOrientation: { type: 'landscapePrimary', angle: 0 },
  }).catch(() => {});
  const r = await cdp.send('Runtime.evaluate', {
    returnByValue: true,
    expression: "JSON.stringify({iw:innerWidth,ih:innerHeight,ow:outerWidth,oh:outerHeight,sw:screen.width,sh:screen.height,saw:screen.availWidth,sah:screen.availHeight,dpr:devicePixelRatio,wd:navigator.webdriver,focus:document.hasFocus()})",
  }).catch(() => null);
  const sv = (r && r.result && r.result.value) || 'unavailable';
  try { const so = JSON.parse(sv); so.src = 'su16Prepare'; so.at = Date.now(); LAST_PROBE = so; PROBE_HITS++; } catch (e) {} // su16Prepare capture
  su15Log('surface ' + sv);
}
