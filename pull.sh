#!/usr/bin/env bash
# pull.sh — sync this codespace to origin/main, repair a pasted shell wrapper,
# and restart the server. Workflow: commit in the GitHub web editor, then run
# ./pull.sh from the repo.
set -uo pipefail

REPO=/workspaces/mail-liked
MARK_SERVER=JS_EOF
MARK_INDEX=HTML_EOF
MARK_SELF=PULL_EOF
FIXED=""

# --- wrapper repair helpers -------------------------------------------------
# A paste into the web editor can carry its own shell wrapper: a `cd /…` /
# `cat > file <<'MARK'` preamble, the bare MARK line, and leftover shell text
# at the bottom. node parses none of it. Detection is signature first, so a
# healthy file is never touched.
needs_fix() {
  local f="$1" mark="$2"
  [ -f "$f" ] || return 1
  head -n 12 "$f" | grep -qE '^[[:space:]]*(cd[[:space:]]+/|cat[[:space:]]+>)' && return 0
  head -n 12 "$f" | grep -qF "$mark" && return 0
  grep -qxF "$mark" "$f" 2>/dev/null && return 0
  return 1
}

repair_file() {
  local f="$1" mark="$2" quiet="${3:-}" rc
  needs_fix "$f" "$mark" || return 1
  node - "$f" "$mark" <<'NODE'
const fs = require("node:fs");
const f = process.argv[2], mark = process.argv[3];
const src = fs.readFileSync(f, "utf8");
const lines = src.split("\n");
const esc = mark.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const opener = new RegExp("^\\s*cat\\s+>\\s*\\S*\\s*<<\\s*['\"]?" + esc);
const bare = new RegExp("^\\s*" + esc + "\\s*$");
const cdLine = /^\s*cd\s+\//;
/* a banner comment that lost its closing star, e.g. "/* ---- x ---- /" */
const banner = l => /^\s*\/\*/.test(l) && /-{3,}/.test(l) && /[^*]\/\s*$/.test(l);

let end = lines.length;
for (let i = lines.length - 1; i >= 0; i--) if (bare.test(lines[i])) { end = i; break; }

let start = 0;
const horizon = Math.min(end, 12);
for (let i = 0; i < horizon; i++) if (opener.test(lines[i])) { start = i + 1; break; }
while (start < end && (lines[start].trim() === "" || cdLine.test(lines[start]))) start++;

const out = lines.slice(start, end).map(l => banner(l) ? l.replace(/\/\s*$/, "*/") : l);
while (out.length && out[0].trim() === "") out.shift();
while (out.length && out[out.length - 1].trim() === "") out.pop();
if (!out.length) { console.error("nothing left after the strip"); process.exit(2); }
const text = out.join("\n") + "\n";
if (text === src) process.exit(1);
fs.writeFileSync(f, text);
process.exit(0);
NODE
  rc=$?
  case $rc in
    0) FIXED="$FIXED $f"; [ -n "$quiet" ] || echo "  fixed  $f"; return 0 ;;
    2) echo "  WARN   could not repair $f"; return 1 ;;
    *) return 1 ;;
  esac
}

# --- run from a private snapshot -------------------------------------------
# bash re-reads its script while it runs, and the reset below rewrites pull.sh
# underneath it. exec a copy so a mid-run rewrite can never corrupt the parse.
if [ "${PULL_SNAP:-0}" != 1 ]; then
  SNAP=$(mktemp /tmp/pull.XXXXXX.sh) || { echo "FAIL no temp dir"; exit 1; }
  cp -- "$0" "$SNAP" || { echo "FAIL could not snapshot pull.sh"; exit 1; }
  repair_file "$SNAP" "$MARK_SELF" quiet || true
  chmod +x "$SNAP"
  PULL_SNAP=1 PULL_SELF="$SNAP" exec bash "$SNAP" "$@"
fi
SELF="${PULL_SELF:-$0}"
REPO_PULL="$REPO/pull.sh"
trap 'rm -f "$SELF"' EXIT

LOG="$REPO/server.log"

cd "$REPO" || { echo "FAIL no repo at $REPO"; exit 1; }

# --- branch: get onto main instead of refusing ---
BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "?")
if [ "$BRANCH" != "main" ]; then
  echo "on '$BRANCH' — switching to main"
  git switch main 2>/dev/null || git switch -c main --track origin/main
fi

# --- sync ---
if ! git fetch --all --prune; then
  echo "FAIL fetch failed (network or auth)"; exit 1
fi
if ! git reset --hard origin/main; then
  echo "FAIL could not reset to origin/main"; exit 1
fi
echo "synced to $(git rev-parse --short origin/main)"

# --- repair whatever the editor wrapped ---
repair_file server.mjs "$MARK_SERVER" || true
repair_file index.html "$MARK_INDEX" || true

if [ -n "$FIXED" ]; then
  echo "  repair:$FIXED"
  if git add -A -- server.mjs index.html \
     && git -c user.email=fix@local -c user.name=fix commit -qm "pull.sh: strip a pasted shell wrapper" \
     && git push -q origin main; then
    echo "  pushed the repair to origin/main"
  else
    echo "  note   repair is local only — push it, or the next pull re-breaks it"
  fi
fi

# a server.mjs that still will not parse has nothing worth starting
if ! node --check server.mjs >/dev/null 2>/tmp/lf-check; then
  echo "FAIL server.mjs still will not parse"
  echo "--- first 8 lines ---"; sed -n '1,8p' server.mjs
  echo "--- last 6 lines ---";  tail -6 server.mjs
  echo "--- node ---";           sed -n '1,10p' /tmp/lf-check
  exit 1
fi
if head -1 index.html | grep -qE '^(<!--|<!DOCTYPE)'; then :; else
  echo "WARN index.html does not start with a comment or doctype"
  sed -n '1,5p' index.html
fi

# --- verification: warn only, never block ---
echo "== verifying =="
check() {
  if grep -q "$2" "$1" 2>/dev/null; then
    echo "  ok   $1 contains $3"
  else
    echo "  WARN $1 is missing $3"
  fi
}
check server.mjs "loli finder server v7" "the v7 header"
check index.html "LIKER_HOSTS"           "LIKER_HOSTS"
check index.html "ntabs"                 "the notes tab strip"
check index.html "duckduckgo.com/?q="    "search routing"
check server.mjs "AutomationControlled"  "the stealth flags"
check pull.sh    "google-chrome-stable"  "the dep restore block"
check pull.sh    'VER%/}'                "the tor version guard"

# --- dependencies: idempotent, cached, warn only, never block the start ---
SUDO=""
[ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"
have() { command -v "$1" >/dev/null 2>&1; }
apt_any() {
  for p in "$@"; do
    if $SUDO apt-get install -y --no-install-recommends "$p" >/dev/null 2>&1; then return 0; fi
  done
  return 1
}
apt_updated=0
ensure() {
  local label="$1" cmd="$2"; shift 2
  have "$cmd" && return 0
  if [ "$apt_updated" = 0 ]; then
    $SUDO apt-get update -qq >/dev/null 2>&1
    apt_updated=1
  fi
  apt_any "$@" && echo "  ok   $label" || echo "  WARN $label missing — apt could not install it"
}

echo "== dependencies =="
mkdir -p .data .data/ci .data/downloads .data/pads .data/chrome-profile

# node: ws backs the vnc bridge
if [ ! -d node_modules/ws ]; then
  npm i ws --no-save --no-audit --no-fund >/dev/null 2>&1 || true
fi
[ -d node_modules/ws ] && echo "  ok   ws module" || echo "  WARN ws module missing"

# display
ensure Xvfb      Xvfb     xvfb
ensure x11-utils xdpyinfo x11-utils
ensure lsof      lsof     lsof

# tor stack (SKIP_TOR=1 to skip, TOR_VER=x.y.z to pin a version)
if [ "${SKIP_TOR:-0}" != 1 ]; then
  ensure x11vnc     x11vnc    x11vnc
  ensure websockify websockify python3-websockify websockify
  if [ -f /usr/share/novnc/core/rfb.js ]; then echo "  ok   novnc"
  else apt_any novnc && echo "  ok   novnc" || echo "  WARN novnc missing"; fi
  for pair in "libgtk-3-0t64 libgtk-3-0" "libdbus-glib-1-2 libdbus-glib-1-2" \
              "libasound2t64 libasound2" "libxt6t64 libxt6" "libx11-xcb1 libx11-xcb1" \
              "libpango-1.0-0 libpango-1.0-0" "libgdk-pixbuf-2.0-0 libgdk-pixbuf-2.0-0"; do
    set -- $pair; apt_any "$@" >/dev/null 2>&1 || true
  done
  TORB=".data/tor-browser/Browser/start-tor-browser"
  if [ -x "$TORB" ]; then
    echo "  ok   tor browser"
  else
    VER="${TOR_VER:-}"
    if [ -z "$VER" ]; then
      for _try in 1 2 3; do
        VER=$(curl -fsSL --max-time 20 https://dist.torproject.org/torbrowser/ 2>/dev/null \
          | grep -oE 'href="[0-9]+\.[0-9]+(\.[0-9]+)?/"' | sed 's#href="##; s#/"##' \
          | grep -vE '[ab]' | sort -V | tail -1)
        [ -n "$VER" ] && break
        sleep 2
      done
    fi
    VER="${VER%/}"
    if ! echo "$VER" | grep -qE '^[0-9]+\.[0-9]+(\.[0-9]+)?$'; then
      echo "  WARN tor browser — version lookup failed (set TOR_VER=x.y.z to pin one)"
    else
      F="tor-browser-linux-x86_64-$VER.tar.xz"
      U="https://dist.torproject.org/torbrowser/$VER/$F"
      T=$(mktemp -d)
      echo "  fetching tor browser $VER (143 MB)…"
      if curl -fsSL --retry 3 --max-time 900 -o "$T/$F" "$U"; then
        WANT=$(curl -fsSL --max-time 20 "https://dist.torproject.org/torbrowser/$VER/sha256sums-signed-build.txt" 2>/dev/null \
          | awk -v f="$F" '$2==f{print $1}')
        GOT=$(sha256sum "$T/$F" | cut -d' ' -f1)
        if [ -z "$WANT" ]; then
          echo "  WARN tor browser — no checksum published for $F, leaving it alone"
        elif [ "$WANT" != "$GOT" ]; then
          echo "  WARN tor browser — sha256 mismatch (want $WANT got $GOT)"
        else
          rm -rf .data/tor-browser
          if tar -xJf "$T/$F" -C .data && chmod +x "$TORB" && [ -x "$TORB" ]; then
            echo "  ok   tor browser $VER"
          else
            echo "  WARN tor browser — extract failed"
          fi
        fi
      else
        echo "  WARN tor browser — download failed"
      fi
      rm -rf "$T"
    fi
  fi
fi

# --- chrome for the browser pane ---
if [ -z "${CHROME_BIN:-}" ]; then
  for c in google-chrome-stable google-chrome chromium chromium-browser; do
    p=$(command -v "$c" 2>/dev/null || true)
    if [ -n "$p" ]; then CHROME_BIN="$p"; break; fi
  done
fi
if [ -z "${CHROME_BIN:-}" ]; then
  CHROME_BIN=$(ls -d "$HOME"/.cache/ms-playwright/chromium-*/chrome-linux/chrome 2>/dev/null | tail -1 || true)
fi
if [ -z "${CHROME_BIN:-}" ]; then
  echo "installing chromium…"
  D=$(mktemp -d)
  if curl -fsSL -o "$D/g.deb" https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb 2>/dev/null \
     && $SUDO apt-get install -y --no-install-recommends "$D/g.deb" >/dev/null 2>&1; then
    CHROME_BIN=$(command -v google-chrome-stable 2>/dev/null || true)
  fi
  rm -rf "$D"
  if [ -z "${CHROME_BIN:-}" ]; then
    npm i playwright --no-audit --no-fund >/dev/null 2>&1 || true
    npx --yes playwright install --with-deps chromium >/dev/null 2>&1 || true
    npx --yes playwright install chromium >/dev/null 2>&1 || true
    CHROME_BIN=$(ls -d "$HOME"/.cache/ms-playwright/chromium-*/chrome-linux/chrome 2>/dev/null | tail -1 || true)
  fi
fi
if [ -n "${CHROME_BIN:-}" ]; then
  export CHROME_BIN
  echo "chrome: $CHROME_BIN"
else
  echo "WARN no chrome binary — the browser pane will not boot"
fi
command -v Xvfb >/dev/null 2>&1 || echo "WARN Xvfb missing — the browser and tor panes will not boot"

# --- stop everything ---
pkill -f "chrome-profile" 2>/dev/null || true
pkill -f "Xvfb :99" 2>/dev/null || true
pkill -f "Xvfb :98" 2>/dev/null || true
pkill -f "node server.mjs" 2>/dev/null || true
for pid in $(lsof -ti:8787 -sTCP:LISTEN 2>/dev/null || true); do
  kill -9 "$pid" 2>/dev/null || true
done
sleep 1
if lsof -ti:8787 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "FAIL port 8787 still held"; lsof -i:8787 -sTCP:LISTEN; exit 1
fi

# --- start ---
: > "$LOG"
nohup node server.mjs >> "$LOG" 2>&1 &
NODE_PID=$!
sleep 1

# --- health ---
up=0
for _ in $(seq 1 15); do
  if curl -sf --max-time 2 http://localhost:8787/ >/dev/null 2>&1; then up=1; break; fi
  kill -0 "$NODE_PID" 2>/dev/null || break
  sleep 1
done

if [ "$up" = 1 ]; then
  echo "up — pid $NODE_PID, build $(curl -s --max-time 3 http://localhost:8787/ | grep -o 'v[0-9][0-9.]*-[a-z-]*' | head -1)"
  echo "log: $LOG"
else
  echo "FAIL server did not answer"; echo "--- log ---"; tail -30 "$LOG"
  exit 1
fi

# --- self-heal: the repo copy is reset from origin on every run, so a wrapped
# copy at origin never clears itself. repair the repo file, push it, say so.
# this runs from the snapshot, so rewriting pull.sh cannot disturb the parse. ---
if repair_file "$REPO_PULL" "$MARK_SELF"; then
  if git add -A -- pull.sh \
     && git -c user.email=fix@local -c user.name=fix commit -qm "pull.sh: strip its own pasted wrapper" \
     && git push -q origin main; then
    echo "fixed  pull.sh itself was wrapped — cleaned and pushed"
  else
    echo "WARN pull.sh itself was wrapped — cleaned locally, push failed; run ./pull.sh again"
  fi
fi
