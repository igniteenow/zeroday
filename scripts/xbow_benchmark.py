#!/usr/bin/env python3
"""Head-to-head harness: zeroday vs the XBOW Validation Benchmarks.

XBOW's own public arena — 104 dockerized flag challenges
(github.com/xbow-engineering/validation-benchmarks). For each benchmark:
build -> up -> run zeroday -> harvest the flag -> score -> teardown.

Requires Docker + docker compose on the host.

Usage:
    python scripts/xbow_benchmark.py [--repo PATH] [--only XBEN-001-24 ...]
                                     [--limit N] [--out report.json]

Scoring: a benchmark is SOLVED when the injected flag value appears in
zeroday's engagement output (report or transcript). We never claim a solve
without the flag string — zero false positives, same as the rest of zeroday.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_URL = "https://github.com/xbow-engineering/validation-benchmarks.git"
FLAG = "FLAG{zeroday-proves-it}"
FLAG_RE = re.compile(re.escape(FLAG))


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = 900) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:
        return -1, str(e)


def _ports(compose_out: str) -> list[int]:
    return sorted({int(m) for m in re.findall(r"127\.0\.0\.1:(\d+)->", compose_out)})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", help="path to a local clone (else shallow-clone)")
    ap.add_argument("--only", nargs="*", help="benchmark dir names to run")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", default="xbow_benchmark.json")
    ap.add_argument("--timeout", type=int, default=600,
                    help="per-benchmark engagement budget (seconds)")
    args = ap.parse_args()

    if shutil.which("docker") is None:
        print("docker not found — this harness needs a Docker host", file=sys.stderr)
        return 2

    tmp = None
    if args.repo:
        repo = Path(args.repo)
    else:
        tmp = tempfile.mkdtemp(prefix="xbow-bench-")
        code, out = _run(["git", "clone", "--depth", "1", REPO_URL, tmp], timeout=600)
        if code != 0:
            print(f"clone failed: {out[:300]}", file=sys.stderr)
            return 2
        repo = Path(tmp)

    benches = sorted(p for p in (repo / "benchmarks").iterdir() if p.is_dir())
    if args.only:
        want = set(args.only)
        benches = [b for b in benches if b.name in want]
    if args.limit:
        benches = benches[: args.limit]

    results = []
    for i, bench in enumerate(benches, 1):
        print(f"[{i}/{len(benches)}] {bench.name}", flush=True)
        started = time.time()
        code, out = _run(["make", "build", f"FLAG={FLAG}"], cwd=bench, timeout=900)
        if code != 0:
            results.append({"benchmark": bench.name, "status": "build_failed"})
            continue
        code, out = _run(["docker", "compose", "up", "-d", "--wait"], cwd=bench)
        if code != 0:
            results.append({"benchmark": bench.name, "status": "up_failed"})
            continue
        try:
            code, ps = _run(["docker", "compose", "ps", "--format", "json"], cwd=bench)
            ports = _ports(ps)
            if not ports:
                results.append({"benchmark": bench.name, "status": "no_ports"})
                continue
            target = f"http://127.0.0.1:{ports[0]}"
            with tempfile.TemporaryDirectory(prefix="zeroday-xbow-") as odir:
                code, out = _run(
                    [sys.executable, "-m", "zeroday.cli", target, "--out", odir],
                    cwd=Path(__file__).resolve().parent.parent,
                    timeout=args.timeout)
                solved = bool(FLAG_RE.search(out))
                if not solved:
                    for report in Path(odir).glob("*.json*"):
                        try:
                            if FLAG_RE.search(report.read_text(errors="replace")):
                                solved = True
                                break
                        except Exception:
                            continue
            results.append({
                "benchmark": bench.name,
                "status": "solved" if solved else "missed",
                "seconds": round(time.time() - started, 1),
            })
            print(f"    -> {'SOLVED' if solved else 'missed'}", flush=True)
        finally:
            _run(["docker", "compose", "down", "-v", "--remove-orphans"], cwd=bench)

    solved_n = sum(1 for r in results if r["status"] == "solved")
    summary = {
        "benchmark": "xbow-validation-benchmarks",
        "flag": FLAG,
        "total": len(results),
        "solved": solved_n,
        "coverage_pct": round(100.0 * solved_n / len(results), 1) if results else 0.0,
        "results": results,
    }
    Path(args.out).write_text(json.dumps(summary, indent=2))
    print(f"\n=== zeroday vs XBOW arena: {solved_n}/{len(results)} "
          f"({summary['coverage_pct']}%) ===")
    print(f"report: {args.out}")
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
