#!/usr/bin/env bash
# zeroday installer — clone, run this, hunt.
#
#   ./install.sh
#
# What it does: finds a Python 3.10+, creates .venv (once), installs zeroday
# into it, and verifies the install with `zeroday doctor`. Idempotent: re-run
# any time; it only does what's missing.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] zeroday installer"

# 1. Python ---------------------------------------------------------------
PY=""
for cand in python3 python py; do
  if command -v "$cand" >/dev/null 2>&1; then
    ver=$("$cand" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || echo "0.0")
    case "$ver" in
      3.1[0-9]*|3.[2-9][0-9]*|[4-9].*) PY="$cand"; break ;;
    esac
  fi
done
if [ -z "$PY" ]; then
  echo "[!] Python 3.10+ not found. Install it from https://python.org and re-run."
  exit 1
fi
echo "[*] Python: $PY ($ver)"

# 2. Virtualenv -----------------------------------------------------------
if [ ! -d .venv ]; then
  echo "[*] Creating .venv ..."
  "$PY" -m venv .venv
fi

# venv python (POSIX vs Windows-venv layout)
if [ -x .venv/bin/python ]; then
  VPY=.venv/bin/python
else
  VPY=.venv/Scripts/python.exe
fi

# 3. Install --------------------------------------------------------------
echo "[*] Installing zeroday ..."
if command -v uv >/dev/null 2>&1; then
  uv pip install --python "$VPY" -e .
else
  "$VPY" -m ensurepip --upgrade 2>/dev/null || true
  "$VPY" -m pip install --quiet --upgrade pip
  "$VPY" -m pip install -e .
fi

# 4. Verify ---------------------------------------------------------------
if [ -x .venv/bin/zeroday ]; then
  ZD=.venv/bin/zeroday
else
  ZD=.venv/Scripts/zeroday.exe
fi
echo "[*] Verifying install ..."
"$ZD" --version >/dev/null 2>&1 || true
"$ZD" doctor || true

echo
echo "[+] Installed. Start the agent:"
echo "    $ZD"
echo "  (first run asks three setup questions, then you're hunting)"
