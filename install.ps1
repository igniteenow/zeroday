# zeroday installer (Windows) — clone, run this, hunt.
#
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# Finds Python 3.10+, creates .venv (once), installs zeroday into it, and
# verifies with `zeroday doctor`. Idempotent: re-run any time.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)

Write-Host "[*] zeroday installer"

$vpy = ".venv\Scripts\python.exe"

# 1-3. Python + venv + install ----------------------------------------------
if (Get-Command uv -ErrorAction SilentlyContinue) {
  # uv finds (or fetches) Python itself — immune to the WindowsApps stub.
  Write-Host "[*] Using uv"
  if (-not (Test-Path .venv)) {
    Write-Host "[*] Creating .venv ..."
    uv venv .venv --python 3.11
  }
  Write-Host "[*] Installing zeroday ..."
  uv pip install --python $vpy -e .
  uv pip install --python $vpy keyring --quiet
} else {
  # No uv: detect a REAL Python (the Microsoft Store 'python' stub prints
  # nothing and must not match).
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
  if (-not (Test-Path .venv)) {
    Write-Host "[*] Creating .venv ..."
    & $py -m venv .venv
  }
  Write-Host "[*] Installing zeroday ..."
  try { & $vpy -m ensurepip --upgrade 2>$null } catch { }
  & $vpy -m pip install --quiet --upgrade pip
  & $vpy -m pip install -e .
  & $vpy -m pip install --quiet keyring   # OS credential store for API keys
}

# 4. PATH shim — `zeroday` must run from any folder, like every other CLI --
$bin = Join-Path $env:USERPROFILE ".local\bin"
New-Item -ItemType Directory -Force $bin | Out-Null
$shim = Join-Path $bin "zeroday.cmd"
$exe = Join-Path (Get-Location) ".venv\Scripts\zeroday.exe"
Set-Content -Path $shim -Encoding ASCII -Value "@echo off`r`n`"$exe`" %*`r`n"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($userPath -split ";") -notcontains $bin) {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$bin", "User")
  Write-Host "[+] Added $bin to your user PATH (open a NEW terminal for it to apply)"
}
$env:Path = "$env:Path;$bin"

# 5. Verify ---------------------------------------------------------------
$zd = ".venv\Scripts\zeroday.exe"
Write-Host "[*] Verifying install ..."
try { & $zd doctor } catch { }

Write-Host ""
Write-Host "[+] Installed. Start the agent from any folder:"
Write-Host "    zeroday"
Write-Host "  (first run walks you through provider + API key; Ctrl+S reopens Settings)"
