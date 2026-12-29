# zeroday installer (Windows) — clone, run this, hunt.
#
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# Finds Python 3.10+, creates .venv (once), installs zeroday into it, and
# verifies with `zeroday doctor`. Idempotent: re-run any time.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)

Write-Host "[*] zeroday installer"

# 1. Python ---------------------------------------------------------------
$py = $null
foreach ($cand in @("python", "py", "python3")) {
  try {
    $ver = & $cand -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>$null
    if ($ver -match '^3\.(1[0-9]|[2-9][0-9])' -or $ver -match '^[4-9]\.') { $py = $cand; break }
  } catch { }
}
if (-not $py) {
  Write-Host "[!] Python 3.10+ not found. Install it from https://python.org (tick 'Add to PATH') and re-run."
  exit 1
}
Write-Host "[*] Python: $py ($ver)"

# 2. Virtualenv -----------------------------------------------------------
if (-not (Test-Path .venv)) {
  Write-Host "[*] Creating .venv ..."
  & $py -m venv .venv
}
$vpy = ".venv\Scripts\python.exe"

# 3. Install --------------------------------------------------------------
Write-Host "[*] Installing zeroday ..."
if (Get-Command uv -ErrorAction SilentlyContinue) {
  uv pip install --python $vpy -e .
} else {
  try { & $vpy -m ensurepip --upgrade 2>$null } catch { }
  & $vpy -m pip install --quiet --upgrade pip
  & $vpy -m pip install -e .
}

# 4. Verify ---------------------------------------------------------------
$zd = ".venv\Scripts\zeroday.exe"
Write-Host "[*] Verifying install ..."
try { & $zd doctor } catch { }

Write-Host ""
Write-Host "[+] Installed. Start the agent:"
Write-Host "    $zd"
Write-Host "  (first run asks three setup questions, then you're hunting)"
