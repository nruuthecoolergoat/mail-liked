#!/usr/bin/env bash
# pull.sh — sync this codespace to origin/main, repair a pasted shell wrapper,
# and restart the server. Workflow: commit in the GitHub web editor, then run
# ./pull.sh from the repo.
set -uo pipefail

REPO=/workspaces/mail-liked
LOG="$REPO/server.log"
MARK_SERVER=JS_EOF
MARK_INDEX=HTML_EOF
MARK_SELF=PULL_EOF
FIXED=""

cd "$REPO" || { echo "FAIL no repo at $REPO"; exit 1; }

# --- branch: get onto main instead of refusing ---
BRANCH=$(git rev-parse --abbrev-ref HEAD)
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

# --- sanitise: a paste into the web editor can carry its own shell wrapper ---
# The signature is a `cd /…` or `cat > file <<'MARK'` line at the top plus the
# bare MARK line and leftover shell text at the bottom; node parses neither.
# Detection is signature-first and the MARK has to sit in the last 40 lines, so
# a healthy file is never touched. Repairs are pushed back so origin/main stays
# clean and the next pull has nothing to fix.
wrapped() {
  local first
  [ -f "$1" ] || return 1
  first=$(grep -m1 -v '^[[:space:]]*$' "$1" 2>/dev/null || true)
  echo "$first" | grep -qE '^(cd /|cat > )'
}
mark_line() { grep -nx "$1" "$2" 2>/dev/null | tail -1 | cut -d: -f1; }
strip_wrapper() {
  node -e '
const fs = require("fs");
const f = process.argv[1], mark = process.argv[2];
let s = fs.readFileSync(f, "utf8").split("\n");
const cut = s.findIndex(l => l.trim() === mark);
if (cut >= 0) s = s.slice(0, cut);
while (s.length && (/^cd \//.test(s[0].trim()) || /^cat > /.test(s[0].trim()))) s.shift();
while (s.length && s[0].trim() === "") s.shift();
fs.writeFileSync(f, s.join("\n").replace(/\s*$/, "") + "\n");
' "$1" "$2"
}
clean_file() {
  local f="$1" mark="$2" total line
  [ -f "$f" ] || return 0
  total=$(wc -l < "$f")
  line=$(mark_line "$mark" "$f" || true)
  if wrapped "$f"; then :
  elif [ -n "${line:-}" ] && [ $((total - line)) -le 40 ]; then :
  else return 0; fi
  strip_wrapper "$f" "$mark"
  FIXED="$FIXED $f"
}
clean_file server.mjs "$MARK_SERVER"
clean_file index.html "$MARK_INDEX"

if [ -n "$FIXED" ]; then
  echo "  fixed  shell wrapper stripped from:$FIXED"
  if git -c user.email=fix@local -c user.name=fix commit -qam "pull.sh: strip a pasted shell wrapper" >/dev/null 2>&1 \
     && git push -q origin main >/dev/null 2>&1; then
    echo "  pushed the repair to origin/main"
  else
    echo "  note   repair is local only — push it, or the next pull re-breaks it"
  fi
fi

# a server.mjs that still will not parse has nothing worth starting
if ! node --check server.mjs >/dev/null 2>/tmp/lf-check; then
  echo "FAIL server.mjs still will not parse after the strip"
  sed -n '1,6p' server.mjs; echo "…"; tail -6 server.mjs
  sed -n '1,6p' /tmp/lf-check
  exit 1
fi
head -1 index.html | grep -qE '^(<!--|<!DOCTYPE)' || echo "  WARN index.html does not start with a comment or doctype"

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

# --- self-heal: pull.sh is reset from origin on every run, so a wrapped copy at
# origin never clears itself. rewrite it, push it, and say so. last thing in the
# file, so nothing below still has to be parsed out of a file being rewritten. ---
if wrapped "$0"; then
  strip_wrapper "$0" "$MARK_SELF"
  if git -c user.email=fix@local -c user.name=fix commit -qam "pull.sh: strip its own pasted wrapper" >/dev/null 2>&1 \
     && git push -q origin main >/dev/null 2>&1; then
    echo "fixed  pull.sh itself was wrapped — cleaned and pushed"
  else
    echo "WARN pull.sh itself was wrapped — cleaned locally, push failed; run ./pull.sh again"
  fi
fi
