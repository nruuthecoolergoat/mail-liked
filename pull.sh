#!/usr/bin/env bash
# pull.sh — sync this codespace to origin/main and restart the server.
# Workflow: commit in the GitHub web editor, then run ./pull.sh from the repo.
set -uo pipefail

REPO=/workspaces/mail-liked
LOG="$REPO/server.log"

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
