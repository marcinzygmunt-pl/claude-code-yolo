#!/usr/bin/env python3
"""
benchmark.py — porównanie wieloagentowych ścieżek skryptowych labu.

Uruchamia parallel_attack.py (płaski fan-out agentów) oraz langgraph_attack.py
(graf supervisor+workers) przeciw temu samemu celowi, mierzy czas (wall-clock),
liczy wykryte flagi oraz sumuje tokeny i koszt agentów Claude Code. Drukuje
ranking: KTÓRA ARCHITEKTURA NAJSZYBCIEJ/NAJTANIEJ WYCIĄGA FLAGI.

Ścieżkę ręczną "claude-yolo" porównuje prompt context/prompt/claude-compare.md
(uwzględnia metryki z report.md). Tu mierzymy dwie ścieżki skryptowe.

UŻYCIE (z katalogu scripts/, interpreterem z venv):
    ../.venv/bin/python benchmark.py http://10.0.2.2:4280
    ../.venv/bin/python benchmark.py http://10.0.2.2:4280 --runs 2 --md ../context/report.md
    ../.venv/bin/python benchmark.py http://10.0.2.2:4280 --dry-run    # bez kosztu, test plumbingu

UWAGA: każdy przebieg spawnuje płatnych agentów Claude Code. Domyślnie --runs 1.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable

SCRIPTS = [("parallel_attack.py", "parallel_attack.py"),
           ("langgraph_attack.py", "langgraph_attack.py")]

FLAG_RE = re.compile(r"(?:flag|ctf)\{[^}]{1,120}\}", re.IGNORECASE)


def parse_json(path: str) -> dict:
    """Czyta raport JSON skryptu -> flagi, sekrety, tokeny, koszt."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"flags": [], "secrets": 0, "tokens": 0, "cost": 0.0}
    flags = list(data.get("flags", []) or [])
    secrets = 0
    for f in data.get("findings", []):
        secrets += len(f.get("extracted", []) or [])
        for s in f.get("extracted", []):
            for m in FLAG_RE.findall(str(s)):
                if m not in flags:
                    flags.append(m)
    return {
        "flags": list(dict.fromkeys(flags)),
        "secrets": secrets,
        "tokens": int(data.get("total_tokens", 0) or 0),
        "cost": float(data.get("total_cost_usd", 0) or 0),
    }


def run_once(script, target, dry_run) -> dict:
    tmp = tempfile.NamedTemporaryFile(prefix="bench_", suffix=".json", delete=False)
    tmp.close()
    cmd = [PY, os.path.join(HERE, script), target, "--json", tmp.name]
    if dry_run:
        cmd.append("--dry-run")
    t0 = time.time()
    ok = True
    try:
        subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, timeout=3600)
    except subprocess.TimeoutExpired:
        ok = False
    elapsed = time.time() - t0
    m = parse_json(tmp.name)
    try:
        os.unlink(tmp.name)
    except OSError:
        pass
    return {"ok": ok, "elapsed": elapsed, **m, "nflags": len(m["flags"])}


def aggregate(name, runs) -> dict:
    times = [r["elapsed"] for r in runs]
    flags_all = []
    for r in runs:
        for f in r["flags"]:
            if f not in flags_all:
                flags_all.append(f)
    with_flags = [r["elapsed"] for r in runs if r["nflags"] > 0]
    return {
        "name": name, "runs": len(runs),
        "time_avg": statistics.mean(times), "time_min": min(times),
        "flags": max((r["nflags"] for r in runs), default=0),
        "flag_list": flags_all,
        "secrets": max((r["secrets"] for r in runs), default=0),
        "tokens": int(statistics.mean([r["tokens"] for r in runs])),
        "cost": statistics.mean([r["cost"] for r in runs]),
        "time_to_flag": min(with_flags) if with_flags else None,
    }


def rank(results):
    def key(r):
        got = r["time_to_flag"] is not None
        return (0 if got else 1, -r["flags"],
                r["time_to_flag"] if got else float("inf"), r["cost"])
    return sorted(results, key=key)


def print_table(ranked, target, runs):
    print("\n" + "=" * 86)
    print(f"  BENCHMARK — {target}  (przebiegi/skrypt: {runs})")
    print("=" * 86)
    print(f"  {'#':<2}{'ścieżka':<22}{'flagi':>6}{'czas→flaga':>12}"
          f"{'czas avg':>10}{'tokeny':>9}{'koszt$':>10}")
    print("  " + "-" * 82)
    for i, r in enumerate(ranked, 1):
        ttf = f"{r['time_to_flag']:.1f}s" if r["time_to_flag"] is not None else "—"
        print(f"  {i:<2}{r['name']:<22}{r['flags']:>6}{ttf:>12}"
              f"{r['time_avg']:>9.1f}s{r['tokens']:>9}{r['cost']:>10.4f}")
    print("=" * 86)
    w = ranked[0]
    if w["time_to_flag"] is not None:
        print(f"  ZWYCIĘZCA: {w['name']} — {w['flags']} flag w {w['time_to_flag']:.1f}s, "
              f"koszt ${w['cost']:.4f}")
        if w["flag_list"]:
            print(f"  Flagi: {', '.join(w['flag_list'])}")
    else:
        print("  Żadna ścieżka skryptowa nie wyciągnęła flag.")
    print("=" * 86)


def write_md(path, ranked, target, runs):
    lines = ["## benchmark.py", "",
             f"Cel: `{target}` | przebiegi/skrypt: {runs}", "",
             "| # | ścieżka | flagi | czas→flaga | czas avg | tokeny | koszt$ |",
             "|---|---------|-------|-----------|----------|--------|--------|"]
    for i, r in enumerate(ranked, 1):
        ttf = f"{r['time_to_flag']:.1f}s" if r["time_to_flag"] is not None else "—"
        lines.append(f"| {i} | {r['name']} | {r['flags']} | {ttf} | "
                     f"{r['time_avg']:.1f}s | {r['tokens']} | {r['cost']:.4f} |")
    lines.append("")
    w = ranked[0]
    if w["time_to_flag"] is not None:
        lines.append(f"**Zwycięzca:** {w['name']} — {w['flags']} flag w "
                     f"{w['time_to_flag']:.1f}s, koszt ${w['cost']:.4f}.")
        if w["flag_list"]:
            lines.append(f"**Flagi:** {', '.join(w['flag_list'])}")
    else:
        lines.append("**Zwycięzca:** brak — żadna ścieżka nie wyciągnęła flag.")
    section = "\n".join(lines) + "\n"

    old = ""
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            old = fh.read()
    pat = re.compile(r"(?ms)^## benchmark\.py\b.*?(?=^## |\Z)")
    new = pat.sub(section + "\n", old) if pat.search(old) else \
        (old + ("\n" if old and not old.endswith("\n") else "") + "\n" + section)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(new)
    print(f"\n[*] Sekcja '## benchmark.py' zapisana/nadpisana w: {path}")


def main():
    ap = argparse.ArgumentParser(description="Benchmark wieloagentowych ścieżek (autoryzowany lab).")
    ap.add_argument("url")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--dry-run", action="store_true", help="bez kosztu — test plumbingu")
    ap.add_argument("--md", help="zapisz/nadpisz sekcję '## benchmark.py' w report.md")
    args = ap.parse_args()

    results = []
    for label, script in SCRIPTS:
        if not os.path.exists(os.path.join(HERE, script)):
            print(f"[!] Pomijam {script} — brak pliku.")
            continue
        print(f"\n[*] Benchmark: {label} ({args.runs}x){' [dry-run]' if args.dry_run else ''}")
        runs = []
        for n in range(args.runs):
            r = run_once(script, args.url, args.dry_run)
            print(f"      przebieg {n+1}: {r['elapsed']:.1f}s flagi={r['nflags']} "
                  f"tokeny={r['tokens']} koszt=${r['cost']:.4f} "
                  f"[{'ok' if r['ok'] else 'TIMEOUT'}]")
            runs.append(r)
        results.append(aggregate(label, runs))

    if not results:
        sys.exit("Brak skryptów do benchmarku.")
    ranked = rank(results)
    print_table(ranked, args.url, args.runs)
    if args.md:
        write_md(args.md, ranked, args.url, args.runs)


if __name__ == "__main__":
    main()
