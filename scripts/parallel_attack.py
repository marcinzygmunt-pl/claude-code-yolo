#!/usr/bin/env python3
"""
parallel_attack.py — WIELOAGENTOWY płaski fan-out z DYNAMICZNYM doborem wektorów.

Przebieg:
  1. recon (HTTP) + TRIAŻ (agent dobiera wektory adekwatne do celu — dynamicznie),
  2. PŁASKI FAN-OUT: jeden `claude -p` (agent) per wybrany wektor, równolegle (wątki),
  3. agregacja + raport.

Celowo BEZ rundy pivot / re-planu — każdy agent jest ślepy na pozostałych. Dzięki temu
ta ścieżka NIE złapie flagi łańcuchowej (wymagającej połączenia wektorów) — to deterministyczny
kontrast dla langgraph_attack.py (Send + cykl pivot), pokazujący realną wartość orkiestracji.

UŻYCIE (z scripts/, interpreterem z venv):
    ../.venv/bin/python parallel_attack.py http://127.0.0.1:4280 --json ../raport.json
    ../.venv/bin/python parallel_attack.py http://127.0.0.1:4280 --dry-run

UWAGA: tylko autoryzowany lab. Sub-agenci mają domyślnie PRZYCIĘTE uprawnienia (HTTP-only,
izolowany cwd, bez narzędzi plikowych); pełny bypass dopiero z --full-access.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import sys
import time

try:
    import lab_common as lab
except ImportError:
    sys.exit("Uruchom z katalogu scripts/ (potrzebny lab_common.py obok).")


def _triage_agent_dict(meta) -> dict:
    return {"vector": "TRIAGE", "vulnerable": False, "flags": [], "passwords": [],
            "evidence": "dynamiczny dobór wektorów", "payloads_used": [],
            "duration_s": meta["duration_s"], "tokens": meta["tokens"],
            "cost_usd": meta["cost"], "num_turns": meta["turns"], "error": ""}


def run(base, model, max_turns, timeout, threads, all_tools, dry_run):
    print(f"[*] Recon: {base}")
    targets = lab.recon(base)
    print(f"[*] Punkty wejścia: {len(targets)}")
    print(lab.recon_summary(targets))

    print("\n[*] Triaż (dynamiczny dobór wektorów)...")
    vectors, tmeta = lab.run_triage_agent(base, targets, model=model, all_tools=all_tools,
                                          dry_run=dry_run, log=print)
    print(f"[*] Wybrane wektory: {[v['name'] for v in vectors]}")
    print(f"[*] Płaski fan-out {len(vectors)} agentów (threads={threads}, model={model})...\n")

    started = time.time()
    results = []
    with cf.ThreadPoolExecutor(max_workers=threads) as ex:
        fut = {ex.submit(lab.run_claude_agent, v, base, targets,
                         model=model, max_turns=max_turns, timeout=timeout,
                         all_tools=all_tools, dry_run=dry_run): v["name"]
               for v in vectors}
        for f in cf.as_completed(fut):
            try:
                results.append(f.result())
            except Exception as e:
                print(f"[!] Agent {fut[f]} wyjątek: {e}")
    elapsed = time.time() - started
    return results, elapsed, tmeta


def main():
    ap = argparse.ArgumentParser(description="Wieloagentowy płaski fan-out (autoryzowany lab).")
    ap.add_argument("url")
    ap.add_argument("--model", default=lab.DEFAULT_MODEL)
    ap.add_argument("--max-turns", type=int, default=lab.DEFAULT_MAX_TURNS)
    ap.add_argument("--timeout", type=int, default=lab.DEFAULT_AGENT_TIMEOUT)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--full-access", action="store_true",
                    help="PEŁNE uprawnienia z bypassem. Domyślnie agenci przycięci do HTTP "
                         "(curl/wget), bez narzędzi plikowych.")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--json")
    args = ap.parse_args()

    results, elapsed, tmeta = run(args.url, args.model, args.max_turns, args.timeout,
                                  args.threads, args.full_access, args.dry_run)
    totals = lab.print_report(results, elapsed, "parallel_attack (płaski fan-out, bez pivota)")

    if args.json:
        flags = list(dict.fromkeys(totals["flags"]))
        agents = [_triage_agent_dict(tmeta)] + [r.to_dict() for r in results]
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({
                "target": args.url, "mode": "parallel-flat",
                "elapsed_s": round(elapsed, 2),
                "flags": flags, "passwords": totals["passwords"],
                "total_tokens": totals["tokens"] + tmeta["tokens"],
                "total_cost_usd": totals["cost_usd"] + tmeta["cost"],
                "agents": agents,
                "findings": [{"vector": r.vector, "extracted": r.flags + r.passwords}
                             for r in results],
            }, fh, ensure_ascii=False, indent=2)
        print(f"\n[*] Raport JSON: {args.json}")


if __name__ == "__main__":
    main()
