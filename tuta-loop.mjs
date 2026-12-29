#!/usr/bin/env node
/* tuta-loop.mjs — drives venice signup + the tuta code read over CDP.
   node tuta-loop.mjs fix      tear chrome down hard, wipe the profile, restart, wait for the port
   node tuta-loop.mjs login    log tuta in and dump what the page actually is
   node tuta-loop.mjs one      one full cycle: fresh alias -> signup -> code -> cookie -> pool
   node tuta-loop.mjs manual   same, but hands the protect-check to you from the start
   node tuta-loop.mjs proxy U  set an egress proxy ("" clears) — needs fix to apply
   node tuta-loop.mjs dump     print the current venice tab state + frames
   node tuta-loop.mjs status   pool state */
import fsp from "node:fs/promises";
import { execFile } from "node:child_process";
const APP = "http://localhost:8787";
const CDP = "http://127.0.0.1:9222";
const PROFILE = ".data/chrome-profile";
const ALIAS_DOMAIN = "nruututamailcom.33mail.com";
const TUTA_USER = "nruu@tutamail.com";
const TUTA_PASS = "wahuiwehaf28728438*";
const TUTA_HOSTS = ["https://app.tuta.com/", "https://app.tutanota.com/", "https://tuta.com/login"];
const SIGNUP = "https://venice.ai/sign-up";
const USED = "used-aliases.txt";
const EMAIL_SEL = "input[type=email],input[name=emailAddress],input[autocomplete=email]";
const CODE_SEL = "input[inputmode=numeric],input[name=code],input[autocomplete='one-time-code']";
const TEXT_SEL = "input[type=text]:not([name=code]),input:not([type])";
const TURNSTILE = 'iframe[src*="challenges.cloudflare.com"],iframe[src*="turnstile"],.cf-turnstile,#cf-challenge,[id*=turnstile]';
const OFFSITE = /appleid\.apple\.com|accounts\.google\.com|login\.microsoftonline\.com|github\.com\/login/i;
const REJECT = /already (?:registered|in use|exists|taken)|not allowed|isn.t allowed|disposable|invalid email|not a valid email|too many|try again later/i;
const CODE_BAD = /incorrect code|invalid code|code is invalid|wrong code/i;

/* punctuation needs real VK codes — charCodeAt gives 46 for "." which is VK_DELETE */
const PUNCT = {
  ".": ["Period", 190, false],
  "-": ["Minus", 189, false],
  "_": ["Minus", 189, true],
  "@": ["Digit2", 50, true],
  "!": ["Digit1", 49, true],
  "+": ["Equal", 187, true],
  " ": ["Space", 32, false]
};

const WS = globalThis.WebSocket || (await import("ws")).default;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const CODE_RE = /(?<!\d)(\d{6})(?!\d)/g;
const genPass = () => "Vv" + Math.random().toString(36).slice(2, 10) + "9!";
const consoleBuf = [];
const sh = (cmd, args) => new Promise(r => execFile(cmd, args, () => r()));

async function newAlias() {
  for (;;) {
    const a = "v7-" + Math.random().toString(36).slice(2, 8) + "@" + ALIAS_DOMAIN;
    const seen = await fsp.readFile(USED, "utf8").catch(() => "");
    if (seen.includes(a)) continue;
    await fsp.appendFile(USED, a + " " + new Date().toISOString() + "\n").catch(() => {});
    return a;
  }
}

async function http(path, method = "GET", body) {
  const r = await fetch(APP + path, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
  return j;
}

const portUp = () => fetch(CDP + "/json/version", { signal: AbortSignal.timeout(700) }).then(r => r.ok).catch(() => false);

async function waitPort(up, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if ((await portUp()) === up) return true;
    await sleep(250);
  }
  return false;
}

async function hardReset() {
  for (let attempt = 1; attempt <= 3; attempt++) {
    await http("/api/chrome/close", "POST", {}).catch(() => {});
    await waitPort(false, 6000);
    await sh("pkill", ["-9", "-f", "chrome-profile"]);
    await sh("pkill", ["-9", "-f", "user-data-dir=" + PROFILE]);
    await waitPort(false, 20000);
    await sleep(900);
    await fsp.rm(PROFILE, { recursive: true, force: true }).catch(() => {});
    await sh("rm", ["-f", PROFILE + "/SingletonLock", PROFILE + "/SingletonSocket", PROFILE + "/SingletonCookie"]);
    try { await http("/api/chrome/start", "POST", {}); } catch (e) { log("start attempt " + attempt + " threw: " + e.message); }
    if (await waitPort(true, 45000)) {
      log("chrome up clean on attempt " + attempt + " · proxy: " + ((await http("/api/chrome/state").catch(() => ({}))).proxy || "(none)"));
      return;
    }
    log("attempt " + attempt + " left the port closed — retrying");
    await sleep(2500);
  }
  throw new Error("chrome never opened the debug port after 3 attempts — check server.log");
}

async function connect() {
  const v = await (await fetch(CDP + "/json/version")).json();
  const ws = new WS(v.webSocketDebuggerUrl);
  await new Promise((ok, no) => {
    ws.addEventListener("open", ok, { once: true });
    ws.addEventListener("error", () => no(new Error("cdp connect failed — is chrome running?")), { once: true });
  });
  let n = 0;
  const wait = new Map();
  const handlers = new Map();
  ws.addEventListener("message", ev => {
    const raw = typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8");
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (m.id && wait.has(m.id)) {
      const p = wait.get(m.id); wait.delete(m.id);
      m.error ? p.no(new Error(m.error.message)) : p.ok(m.result);
      return;
    }
    const hs = m.method && handlers.get(m.method);
    if (hs) for (const h of hs) { try { h(m.params, m.sessionId); } catch {} }
  });
  const send = (method, params = {}, sessionId) => {
    const id = ++n;
    const msg = { id, method, params };
    if (sessionId) msg.sessionId = sessionId;
    ws.send(JSON.stringify(msg));
    return new Promise((ok, no) => {
      wait.set(id, { ok, no });
      setTimeout(() => { if (wait.delete(id)) no(new Error(method + " timeout")); }, 30000);
    });
  };
  const on = (m, fn) => { if (!handlers.has(m)) handlers.set(m, new Set()); handlers.get(m).add(fn); };
  return { send, on, close: () => ws.close() };
}

async function js(tab, body) {
  const r = await tab.cdp.send("Runtime.evaluate",
    { expression: "(() => { " + body + " })()", returnByValue: true, awaitPromise: true }, tab.sid);
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
  return r.result ? r.result.value : undefined;
}

async function attach(cdp, targetId) {
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  const tab = { cdp, sid: sessionId, targetId };
  for (const m of ["Page.enable", "Runtime.enable", "Network.enable"]) await cdp.send(m, {}, sessionId).catch(() => {});
  return tab;
}

async function newTab(cdp, url) {
  const before = await cdp.send("Target.getTargets").catch(() => ({ targetInfos: [] }));
  const ids = new Set(before.targetInfos.map(t => t.targetId));
  await http("/api/chrome/tab", "POST", { kind: "new" });
  let made = null;
  for (let i = 0; i < 40 && !made; i++) {
    await sleep(200);
    const now = await cdp.send("Target.getTargets").catch(() => ({ targetInfos: [] }));
    made = now.targetInfos.find(t => t.type === "page" && !ids.has(t.targetId));
  }
  if (!made) throw new Error("could not open a tab");
  const tab = await attach(cdp, made.targetId);
  await cdp.send("Page.bringToFront", {}, tab.sid).catch(() => {});
  if (url) await cdp.send("Page.navigate", { url }, tab.sid).catch(() => {});
  return tab;
}

const deadPage = tab => js(tab,
  "return /chromewebdata|can.t be reached|DNS_PROBE|ERR_NAME|ERR_CONNECTION|ERR_TUNNEL/.test(location.href + ' ' + document.body.innerText)")
  .catch(() => true);

async function openTuta(cdp) {
  const t = await cdp.send("Target.getTargets").catch(() => ({ targetInfos: [] }));
  const hit = t.targetInfos.find(x => x.type === "page" && /tuta\.com|tutanota\.com/.test(x.url));
  if (hit) {
    const tab = await attach(cdp, hit.targetId);
    if (!(await deadPage(tab))) return tab;
  }
  const tab = await newTab(cdp, null);
  for (const url of TUTA_HOSTS) {
    await cdp.send("Page.navigate", { url }, tab.sid).catch(() => {});
    await sleep(4500);
    if (!(await deadPage(tab))) { log("tuta: loaded " + url); return tab; }
    log("tuta: " + url + " did not load");
  }
  throw new Error("no tuta host loaded");
}

async function waitFor(tab, expr, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await js(tab, "return !!(" + expr + ")").catch(() => false)) return true;
    await sleep(350);
  }
  throw new Error("timeout waiting for " + (what || expr.slice(0, 50)));
}

async function typeHuman(tab, text) {
  for (const ch of text) {
    let code, vk, shift;
    if (/[a-zA-Z]/.test(ch)) { code = "Key" + ch.toUpperCase(); vk = ch.toUpperCase().charCodeAt(0); shift = /[A-Z]/.test(ch); }
    else if (/[0-9]/.test(ch)) { code = "Digit" + ch; vk = ch.charCodeAt(0); shift = false; }
    else if (PUNCT[ch]) { [code, vk, shift] = PUNCT[ch]; }
    else { code = ch; vk = 0; shift = false; }
    const mods = shift ? 8 : 0;
    await tab.cdp.send("Input.dispatchKeyEvent",
      { type: "keyDown", text: ch, unmodifiedText: ch, key: ch, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods }, tab.sid).catch(() => {});
    await tab.cdp.send("Input.dispatchKeyEvent",
      { type: "keyUp", key: ch, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods }, tab.sid).catch(() => {});
    await sleep(30 + Math.random() * 60);
  }
}

const valOf = (tab, sel) => js(tab, `
  const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find(e => e.offsetParent !== null);
  return el ? el.value : null;`);

async function focusField(tab, sel) {
  return js(tab, `
    const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find(e => e.offsetParent !== null);
    if (!el) return false;
    el.focus();
    if (el.select) el.select();
    return true;`);
}

async function fill(tab, sel, text) {
  if (!(await focusField(tab, sel))) return false;

  await tab.cdp.send("Input.insertText", { text }, tab.sid).catch(() => {});
  await sleep(120);
  if ((await valOf(tab, sel)) === text) return true;

  await focusField(tab, sel);
  await tab.cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "a", code: "KeyA", windowsVirtualKeyCode: 65, modifiers: 2 }, tab.sid).catch(() => {});
  await tab.cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "a", code: "KeyA", windowsVirtualKeyCode: 65, modifiers: 2 }, tab.sid).catch(() => {});
  await tab.cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 }, tab.sid).catch(() => {});
  await tab.cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 }, tab.sid).catch(() => {});
  await typeHuman(tab, text);
  await sleep(150);
  if ((await valOf(tab, sel)) === text) return true;

  await js(tab, `
    const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find(e => e.offsetParent !== null);
    if (!el) return false;
    const set = Object.getOwnPropertyDescriptor(el.constructor.prototype, "value").set;
    set.call(el, ${JSON.stringify(text)});
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;`);
  await sleep(150);
  const final = await valOf(tab, sel);
  if (final !== text) throw new Error("field " + sel + " would not take " + JSON.stringify(text) + " (got " + JSON.stringify(final) + ")");
  log("field needed the DOM setter: " + sel);
  return true;
}

async function enter(tab) {
  for (const type of ["keyDown", "keyUp"]) {
    await tab.cdp.send("Input.dispatchKeyEvent",
      { type, key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 }, tab.sid);
  }
}

async function clickAt(tab, x, y) {
  await tab.cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: "none", buttons: 0 }, tab.sid).catch(() => {});
  await sleep(70);
  await tab.cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1 }, tab.sid).catch(() => {});
  await sleep(60);
  await tab.cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", buttons: 0, clickCount: 1 }, tab.sid).catch(() => {});
}

async function clickReal(tab, re) {
  const box = await js(tab, `
    const rx = new RegExp(${JSON.stringify(re.source)}, "i");
    const el = [...document.querySelectorAll("button,[role=button],input[type=submit],a")]
      .find(e => rx.test((e.innerText || e.value || e.getAttribute("aria-label") || "").trim()) && e.offsetParent !== null && !e.disabled);
    if (!el) return null;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return null;
    return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };`);
  if (!box) return false;
  await clickAt(tab, box.x, box.y);
  return true;
}

async function pressSubmit(tab) {
  const box = await js(tab, `
    const pw = [...document.querySelectorAll("input[type=password],input[type=email]")].find(e => e.offsetParent !== null);
    const scope = (pw && pw.closest("form")) || document;
    const skip = /with|google|apple|microsoft|github|sso|single sign|passkey/i;
    const cands = [...scope.querySelectorAll("button[type=submit],input[type=submit],button")]
      .filter(e => e.offsetParent !== null && !e.disabled && !skip.test((e.innerText || e.value || "").trim()));
    const el = cands.find(e => /^(continue|next|sign ?up|create account|get started|submit)$/i.test((e.innerText || e.value || "").trim())) || cands[0];
    if (!el) return null;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return null;
    return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2), label: (el.innerText || el.value || "").trim().slice(0, 30) };`);
  if (!box) return false;
  await clickAt(tab, box.x, box.y);
  return box.label || "button";
}

async function clickTurnstile(tab) {
  const box = await js(tab, `
    const f = document.querySelector(${JSON.stringify(TURNSTILE)});
    if (!f) return null;
    const r = f.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return null;
    return { x: Math.round(r.left + Math.min(30, r.width / 2)), y: Math.round(r.top + Math.min(30, r.height / 2)) };`);
  if (!box) return false;
  await clickAt(tab, box.x, box.y);
  log("clicked the challenge widget");
  return true;
}

const frames = tab => js(tab, `
  return [...document.querySelectorAll("iframe")]
    .map(f => { const r = f.getBoundingClientRect(); return (f.src || "(no src)").slice(0, 110) + " " + Math.round(r.width) + "x" + Math.round(r.height); })
    .join("\\n");`);

const body = tab => js(tab, "return document.body.innerText");

const formShape = tab => js(tab, `
  return [...document.querySelectorAll("input,button,a")]
    .filter(e => e.offsetParent !== null)
    .map(e => e.tagName.toLowerCase() + (e.type ? "[" + e.type + "]" : "") + (e.name ? "[name=" + e.name + "]" : "")
      + (e.getAttribute("aria-label") ? "[aria=" + e.getAttribute("aria-label") + "]" : "")
      + (e.placeholder ? "[ph=" + e.placeholder.slice(0, 20) + "]" : "")
      + " «" + (e.innerText || e.value || "").trim().slice(0, 24) + "»")
    .slice(0, 40).join("\\n");`);

async function dismissBanner(tab) {
  await clickReal(tab, /^(accept|accept all|allow all|got it|agree|ok)$/i).catch(() => {});
  await sleep(300);
}

async function tutaLogin(tab) {
  await waitFor(tab, "document.querySelector('input[type=email],input[type=text],input[type=password]')", 35000, "the tuta login form");
  await sleep(1200);
  await dismissBanner(tab);
  log("login form:\n" + (await formShape(tab)));

  const userField = "input[type=email],input[type=text]";
  if (await js(tab, "return !!document.querySelector('input[type=password]')")) {
    await fill(tab, userField, TUTA_USER);
    await sleep(300);
  } else {
    await fill(tab, userField, TUTA_USER);
    await sleep(500);
    if (!(await clickReal(tab, /next|continue|weiter|login|sign ?in|anmelden|submit/i))) await enter(tab);
    await sleep(2000);
  }

  await waitFor(tab, "document.querySelector('input[type=password]')", 30000, "the password field");
  await fill(tab, "input[type=password]", TUTA_PASS);
  await sleep(400);
  if (!(await clickReal(tab, /^(login|sign ?in|anmelden|next|continue|submit)$/i))) await enter(tab);

  try {
    await waitFor(tab, "!/\\/login/.test(location.href) && !document.querySelector('input[type=password]')", 60000, "the inbox");
  } catch (e) {
    log("login stalled. url: " + (await js(tab, "return location.href").catch(() => "?")));
    log("email field holds: " + JSON.stringify(await valOf(tab, userField).catch(() => null)));
    log("text: " + (await body(tab).catch(() => "")).slice(0, 500));
    throw e;
  }
  const t = await body(tab);
  if (/invalid|wrong|falsch|incorrect/i.test(t.slice(0, 800))) throw new Error("tuta refused the login");
  log("tuta: logged in");
}

async function tutaReady(tab) {
  const u = await js(tab, "return location.href");
  const needs = /\/login/.test(u) || await js(tab, "return !!document.querySelector('input[type=password]')");
  if (needs) await tutaLogin(tab);
}

const listScore = async tab => {
  const t = await body(tab).catch(() => "");
  return (t.match(/\d{1,2}:\d{2}/g) || []).length;
};

/* an opened message hides the list, so its previews vanish from innerText —
   always come back to the list before taking or comparing a baseline */
async function ensureList(tab) {
  if ((await listScore(tab)) >= 3) return true;
  for (let i = 0; i < 5; i++) {
    const clicked = await js(tab, `
      const els = [...document.querySelectorAll("a,button,div[role=button],li,span")]
        .filter(e => e.offsetParent !== null && /^inbox$/i.test((e.innerText || "").trim()));
      const el = els[0];
      if (!el) return false;
      el.click();
      return true;`);
    if (!clicked) await enter(tab).catch(() => {});
    await sleep(1800);
    if ((await listScore(tab)) >= 3) return true;
  }
  return false;
}

async function freshCode(tab, baseline) {
  await ensureList(tab);
  const end = Date.now() + 150000;
  let opened = false, lastLog = 0;

  const hitsOf = async () => {
    const t = await body(tab);
    return [...t.matchAll(/(?<!\d)(\d{6})(?!\d)/g)].map(m => ({
      code: m[1],
      ctx: t.slice(Math.max(0, m.index - 110), m.index + 70).replace(/\s+/g, " ")
    }));
  };

  while (Date.now() < end) {
    const hits = await hitsOf();
    const strong = hits.find(x => !baseline.has(x.code) && /verification code|security code|is your code|venice/i.test(x.ctx));
    if (strong) { log("code context: …" + strong.ctx.slice(-80)); baseline.add(strong.code); return strong.code; }

    if (opened) {
      const inner = await js(tab, `
        return [...document.querySelectorAll("iframe")]
          .map(f => { try { return f.contentDocument ? f.contentDocument.body.innerText : ""; } catch (e) { return ""; } })
          .join("\\n");`);
      const f = [...String(inner || "").matchAll(/(?<!\d)(\d{6})(?!\d)/g)].map(m => m[1]).find(c => !baseline.has(c));
      if (f) { baseline.add(f); return f; }
      const loose = hits.find(x => !baseline.has(x.code));
      if (loose) { baseline.add(loose.code); return loose.code; }
    }

    if (!opened && Date.now() > end - 95000) {
      opened = await js(tab, `
        const rows = [...document.querySelectorAll("div,li,a")]
          .filter(e => e.offsetParent !== null && (e.innerText || "").length < 400);
        const pick = rows.find(e => /verification code/i.test(e.innerText || ""))
          || rows.find(e => /venice|33mail/i.test(e.innerText || ""));
        if (!pick) return false;
        pick.click();
        return true;`);
      log(opened ? "tuta: opened a matching row" : "tuta: nothing to open yet");
    }

    if (Date.now() - lastLog > 15000) {
      lastLog = Date.now();
      log("inbox: " + (await body(tab)).replace(/\s+/g, " ").slice(0, 200));
    }
    await sleep(1200);
  }
  throw new Error("no code arrived in 150s");
}

async function clerkCookie(tab) {
  const r = await tab.cdp.send("Network.getCookies", { urls: ["https://clerk.venice.ai"] }, tab.sid).catch(() => ({}));
  const c = (r.cookies || []).find(x => x.name === "__client" && x.value);
  return c ? c.value : null;
}

const state = tab => js(tab, `
  const vis = e => e && e.offsetParent !== null && !e.disabled;
  const q = sel => [...document.querySelectorAll(sel)].filter(vis)[0] || null;
  const em = q(${JSON.stringify(EMAIL_SEL)});
  const pw = q("input[type=password]");
  return {
    url: location.href,
    offsite: ${OFFSITE}.test(location.href),
    hasEmail: !!em, emailEmpty: !!em && !em.value,
    hasPw: !!pw, pwEmpty: !!pw && !pw.value,
    code: !!q(${JSON.stringify(CODE_SEL)}),
    txt: document.body.innerText.replace(/\\s+/g, " ").slice(0, 400),
    turnstile: !!document.querySelector(${JSON.stringify(TURNSTILE)})
  };`);

async function drive(ven, tuta, baseline, alias, opts = {}) {
  let codeAt = 0, ts = 0, submits = 0, lastSubmit = 0, nameSet = false, lastDump = Date.now();
  let retries = 0, lastRetry = 0, lastPoll = 0, dumped = false, onProtect = false, offsite = 0, badCodes = 0;
  let manual = !!opts.manual, refilled = 0;
  let end = Date.now() + (manual ? 600000 : 360000);
  if (manual) log("manual mode — the loop fills the form, you clear the check in the pane");
  while (Date.now() < end) {
    const s = await state(ven);
    if (REJECT.test(s.txt)) throw new Error("venice says: " + s.txt.slice(0, 220));

    if (CODE_BAD.test(s.txt) && codeAt) {
      badCodes++;
      log("code rejected (" + badCodes + ") — reading again");
      codeAt = 0;
      if (badCodes >= 4) throw new Error("four codes rejected");
      await sleep(2000);
      continue;
    }

    const c0 = await clerkCookie(ven);
    if (c0) { try { await http("/api/venice/accounts", "POST", { cookie: c0, check: true }); return c0; } catch {} }

    if (s.offsite) {
      offsite++;
      if (offsite > 4) throw new Error("kept landing on an offsite oauth host");
      log("offsite: " + s.url.slice(0, 60) + " — back to signup");
      await ven.cdp.send("Page.navigate", { url: SIGNUP }, ven.sid).catch(() => {});
      await sleep(4000);
      continue;
    }

    const protect = /protect-check|Verification didn.t complete/i.test(s.url + " " + s.txt);
    if (protect && !onProtect) { onProtect = true; await ven.cdp.send("Page.bringToFront", {}, ven.sid).catch(() => {}); log("protect-check reached"); }
    else if (!protect) onProtect = false;

    if (protect) {
      const failed = /Verification didn.t complete/i.test(s.txt);
      if (failed && !dumped) {
        dumped = true;
        log("html: " + (await js(ven, `return document.body.innerHTML.replace(/\\s+/g, " ").slice(0, 1600)`)));
        log("console: " + consoleBuf.slice(-12).join(" | ").slice(0, 900));
      }
      if (failed && !manual && retries < 5 && Date.now() - lastRetry > 45000) {
        retries++; lastRetry = Date.now();
        await ven.cdp.send("Page.bringToFront", {}, ven.sid).catch(() => {});
        const hit = await clickReal(ven, /try again|retry|verify/i);
        if (!hit) await clickAt(ven, 300, 380);
        log("protect retry " + retries + "/5" + (hit ? "" : " (body click)"));
        await sleep(5000);
        continue;
      }
      if (failed && !manual && retries >= 5) {
        manual = true;
        end = Date.now() + 600000;
        lastDump = 0;
        await ven.cdp.send("Page.bringToFront", {}, ven.sid).catch(() => {});
        log("!! the check will not clear itself — take over in the chrome pane");
        log("   click Try again, then whatever it asks. the loop grabs the cookie the moment it exists.");
      }
      if (manual) {
        if (s.hasEmail && s.emailEmpty && refilled < 4) { refilled++; if (await fill(ven, EMAIL_SEL, alias)) log("refilled the alias after a reset"); }
        if (s.hasPw && s.pwEmpty) { if (await fill(ven, "input[type=password]", genPass())) log("refilled a password"); }
        if (s.hasEmail && s.hasPw && !s.emailEmpty && !s.pwEmpty && Date.now() - lastSubmit > 8000 && submits < 20) {
          submits++; lastSubmit = Date.now();
          await focusField(ven, "input[type=password]");
          await enter(ven);
          log("resubmitted");
          await sleep(4000);
          continue;
        }
        if (Date.now() - lastDump > 20000) { lastDump = Date.now(); log("manual:", s.txt.slice(0, 120)); }
        await sleep(2000);
        continue;
      }
      if (!failed && Date.now() - lastPoll > 15000) { lastPoll = Date.now(); await clickReal(ven, /verify|continue|try again/i); }
      await sleep(1500);
      continue;
    }

    if (s.turnstile && ts < 6 && !s.code) { ts++; await clickTurnstile(ven); await sleep(3500); continue; }
    if (s.hasEmail && s.emailEmpty) { if (await fill(ven, EMAIL_SEL, alias)) log("email filled"); continue; }
    if (s.hasPw && s.pwEmpty) { if (await fill(ven, "input[type=password]", genPass())) log("password filled"); continue; }

    if (s.code && Date.now() - codeAt > 25000) {
      await tuta.cdp.send("Page.bringToFront", {}, tuta.sid).catch(() => {});
      const c = await freshCode(tuta, baseline);
      await ven.cdp.send("Page.bringToFront", {}, ven.sid).catch(() => {});
      log("code:", c);
      await fill(ven, CODE_SEL, c);
      await enter(ven);
      codeAt = Date.now();
      continue;
    }
    if (!s.code && !s.hasPw && !s.hasEmail && !nameSet) {
      const got = await js(ven, `
        const el = [...document.querySelectorAll(${JSON.stringify(TEXT_SEL)})]
          .find(e => e.offsetParent !== null && !e.value);
        if (!el) return false;
        el.focus();
        return true;`);
      if (got) { await typeHuman(ven, "Nru"); await enter(ven); nameSet = true; log("filled a name step"); await sleep(1200); continue; }
    }
    if (s.hasEmail && s.hasPw && !s.code && !s.emailEmpty && !s.pwEmpty && submits < 20 && Date.now() - lastSubmit > 8000) {
      submits++; lastSubmit = Date.now();
      await focusField(ven, "input[type=password]");
      await enter(ven);
      log("submitted #" + submits + " (enter)");
      await sleep(2500);
      if (submits > 1) {
        const label = await pressSubmit(ven);
        if (label) log("also clicked: " + label);
        await sleep(2500);
      }
      continue;
    }
    if (Date.now() - lastDump > 15000) {
      lastDump = Date.now();
      log("state:", s.url.replace(/^https?:\/\//, "").slice(0, 90), "|", s.txt.slice(0, 120));
    }
    await sleep(1500);
  }
  throw new Error(manual ? "manual window expired — nothing completed" : "signup did not complete in 360s");
}

async function one(cdp, opts = {}) {
  cdp.on("Runtime.consoleAPICalled", p => {
    const t = (p.args || []).map(a => a.value ?? a.description ?? a.type).join(" ");
    if (t) consoleBuf.push(t.slice(0, 200));
  });
  cdp.on("Log.entryAdded", p => { if (p.entry) consoleBuf.push((p.entry.level + ": " + p.entry.text).slice(0, 200)); });

  const tuta = await openTuta(cdp);
  await tutaReady(tuta);
  await ensureList(tuta);
  const baseline = new Set([...(await body(tuta)).matchAll(CODE_RE)].map(m => m[1]));
  log("baseline holds " + baseline.size + " existing code(s)");

  const alias = await newAlias();
  log("alias:", alias);

  const ven = await newTab(cdp, null);
  await ven.cdp.send("Log.enable", {}, ven.sid).catch(() => {});
  await ven.cdp.send("Network.deleteCookies", { name: "__client", url: "https://clerk.venice.ai/" }, ven.sid).catch(() => {});
  await ven.cdp.send("Network.deleteCookies", { name: "__session", url: "https://venice.ai/" }, ven.sid).catch(() => {});
  await ven.cdp.send("Page.navigate", { url: SIGNUP }, ven.sid);

  await waitFor(ven, "document.querySelector('" + EMAIL_SEL + "')", 45000, "the signup email field");
  await dismissBanner(ven);

  const cookie = await drive(ven, tuta, baseline, alias, opts);
  const { account } = await http("/api/venice/accounts", "POST", { cookie, label: alias });
  await ven.cdp.send("Network.deleteCookies", { name: "__client", url: "https://clerk.venice.ai/" }, ven.sid).catch(() => {});
  await ven.cdp.send("Network.deleteCookies", { name: "__session", url: "https://venice.ai/" }, ven.sid).catch(() => {});
  await ven.cdp.send("Page.navigate", { url: SIGNUP }, ven.sid).catch(() => {});
  log("ADDED", account.label, "remaining:", account.remaining, "reset:", new Date(account.resetAt).toLocaleString());
}

async function main() {
  const cmd = process.argv[2] || "one";
  if (cmd === "status") {
    const j = await http("/api/venice/accounts");
    const ready = j.accounts.filter(a => !a.dead && !a.exhausted);
    console.log("ready " + ready.length + " / total " + j.accounts.length);
    for (const a of j.accounts) console.log([a.id, a.kind, a.label, a.dead ? "dead" : a.exhausted ? "spent" : "ok", a.remaining].join(" "));
    return;
  }
  if (cmd === "proxy") {
    const p = process.argv[3] || "";
    const j = await http("/api/chrome/proxy", "POST", { proxy: p });
    log(j.proxy ? "proxy set: " + j.proxy + " — run `node tuta-loop.mjs fix` to apply" : "proxy cleared — run `node tuta-loop.mjs fix` to apply");
    return;
  }
  if (cmd === "fix") { await hardReset(); return; }
  await http("/api/chrome/start", "POST", {}).catch(e => { if (!/ok/.test(e.message)) throw e; });
  const cdp = await connect();
  try {
    if (cmd === "dump") {
      const t = await cdp.send("Target.getTargets").catch(() => ({ targetInfos: [] }));
      const hit = t.targetInfos.find(x => x.type === "page" && /venice\.ai|clerk/.test(x.url));
      if (!hit) return console.log("no venice tab open");
      const tab = await attach(cdp, hit.targetId);
      console.log(JSON.stringify(await state(tab), null, 2));
      console.log("--- frames ---\n" + (await frames(tab)));
    } else if (cmd === "login") {
      const tuta = await openTuta(cdp);
      await tutaLogin(tuta);
      await ensureList(tuta);
      console.log("--- inbox ---\n" + (await body(tuta)).slice(0, 400));
    } else if (cmd === "one") {
      await one(cdp, {});
    } else if (cmd === "manual") {
      await one(cdp, { manual: true });
    } else {
      throw new Error("unknown command " + cmd);
    }
  } finally {
    cdp.close();
  }
}

main().catch(e => { console.error("FAIL:", e.message); process.exit(1); });
