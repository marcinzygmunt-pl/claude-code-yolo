#!/usr/bin/env python3
"""
langgraph_attack.py — WIELOAGENTOWY graf LangGraph z DYNAMICZNYM fan-outem i CYKLEM PIVOT.

Tu LangGraph realnie zarabia na siebie (w przeciwieństwie do statycznego fan-outu):
  - triage  : agent dobiera wektory dynamicznie (jak w parallel),
  - dispatch: dynamiczny fan-out przez **Send API** — tyle workerów, ile wektorów w runtime,
  - worker  : `claude -p` per wektor (bariera superstep przed bramką),
  - gate    : decyzja — jeśli runda 1 coś znalazła, odpal **PIVOT** (re-plan/shared state),
  - pivot   : łączy zdobycz, by sięgnąć flag NIEDOSTĘPNYCH pojedynczym wektorem (łańcuch),
  - synth   : raport.

Cykl plan→workery→pivot to coś, czego płaski fan-out (parallel_attack.py) nie umie —
dlatego tylko ta ścieżka łapie flagę łańcuchową. To deterministyczna przewaga orkiestracji.

UŻYCIE:
    ../.venv/bin/python langgraph_attack.py http://127.0.0.1:4280 --json ../raport_lg.json
    ../.venv/bin/python langgraph_attack.py http://127.0.0.1:4280 --mermaid
    ../.venv/bin/python langgraph_attack.py http://127.0.0.1:4280 --dry-run
"""
from __future__ import annotations

import argparse
import json
import operator
import sys
import time
from typing import Annotated, TypedDict

try:
    import lab_common as lab
except ImportError:
    sys.exit("Uruchom z katalogu scripts/ (potrzebny lab_common.py obok).")

try:
    from langgraph.graph import StateGraph, START, END
    try:
        from langgraph.types import Send          # LangGraph >= 1.0
    except ImportError:
        from langgraph.constants import Send      # starsze wersje
except ImportError:
    sys.exit("Brak LangGraph. Zainstaluj: pip install langgraph")


class AttackState(TypedDict):
    base: str
    cfg: dict
    targets: list
    vectors: list
    triage_meta: dict
    results: Annotated[list, operator.add]   # scalane z workerów i pivota
    started: float


def node_triage(state: AttackState) -> dict:
    base = state["base"]
    print(f"[graph] recon: {base}")
    cfg = state["cfg"]
    meta = {"tokens": 0, "cost": 0.0, "duration_s": 0.0, "turns": 0}
    try:
        targets = lab.recon(base)
        print(f"[graph] recon: {len(targets)} punktów wejścia")
        vectors, meta = lab.run_triage_agent(base, targets, model=cfg["model"],
                                             all_tools=cfg["all_tools"], dry_run=cfg["dry_run"],
                                             log=lambda m: print("    " + m))
    except Exception as e:
        print(f"[graph] triage BŁĄD: {e} -> fallback")
        targets = []
        vectors = lab.select_vectors(targets)
    print(f"[graph] triage -> wektory: {[v['name'] for v in vectors]}")
    return {"targets": targets, "vectors": vectors, "triage_meta": meta,
            "started": time.time()}


def dispatch_workers(state: AttackState):
    """Dynamiczny fan-out: jeden Send per wybrany wektor (runtime)."""
    payload = {"base": state["base"], "cfg": state["cfg"], "targets": state["targets"]}
    return [Send("worker", {**payload, "vector": v}) for v in state["vectors"]]


def node_worker(payload: dict) -> dict:
    cfg, v = payload["cfg"], payload["vector"]
    try:
        r = lab.run_claude_agent(v, payload["base"], payload["targets"],
                                 model=cfg["model"], max_turns=cfg["max_turns"],
                                 timeout=cfg["timeout"], all_tools=cfg["all_tools"],
                                 dry_run=cfg["dry_run"], log=lambda m: print("    " + m))
    except Exception as e:
        print(f"[graph] worker {v['name']} BŁĄD: {e}")
        r = lab.AgentResult(vector=v["name"], error=f"wyjątek: {e}")
    return {"results": [r]}


def node_gate(state: AttackState) -> dict:
    return {}  # bariera po wszystkich workerach (superstep)


def decide_pivot(state: AttackState):
    """Jeśli runda 1 znalazła jakiekolwiek sekrety -> odpal pivot (łańcuch). Inaczej synth."""
    cfg = state["cfg"]
    has_loot = any((r.flags or r.passwords) for r in state["results"])
    if cfg["dry_run"] or not has_loot:
        return "synth"
    return [Send("pivot", {"base": state["base"], "cfg": cfg,
                           "prior": list(state["results"])})]


def node_pivot(payload: dict) -> dict:
    cfg = payload["cfg"]
    try:
        r = lab.run_pivot_agent(payload["base"], payload["prior"], model=cfg["model"],
                                max_turns=cfg["max_turns"], timeout=cfg["timeout"],
                                all_tools=cfg["all_tools"], dry_run=cfg["dry_run"],
                                log=lambda m: print("    " + m))
    except Exception as e:
        print(f"[graph] pivot BŁĄD: {e}")
        r = lab.AgentResult(vector="PIVOT", error=f"wyjątek: {e}")
    return {"results": [r]}


def node_synth(state: AttackState) -> dict:
    elapsed = time.time() - state["started"]
    lab.print_report(state["results"], elapsed,
                     "langgraph_attack (Send + cykl pivot)")
    return {}


def build_graph():
    g = StateGraph(AttackState)
    g.add_node("triage", node_triage)
    g.add_node("worker", node_worker)
    g.add_node("gate", node_gate)
    g.add_node("pivot", node_pivot)
    g.add_node("synth", node_synth)
    g.add_edge(START, "triage")
    g.add_conditional_edges("triage", dispatch_workers, ["worker"])  # dynamiczny fan-out
    g.add_edge("worker", "gate")                                     # bariera
    g.add_conditional_edges("gate", decide_pivot, ["pivot", "synth"])  # cykl pivot albo koniec
    g.add_edge("pivot", "synth")
    g.add_edge("synth", END)
    return g.compile()


def main():
    ap = argparse.ArgumentParser(description="Wieloagentowy graf LangGraph (Send + pivot).")
    ap.add_argument("url")
    ap.add_argument("--model", default=lab.DEFAULT_MODEL)
    ap.add_argument("--max-turns", type=int, default=lab.DEFAULT_MAX_TURNS)
    ap.add_argument("--timeout", type=int, default=lab.DEFAULT_AGENT_TIMEOUT)
    ap.add_argument("--full-access", action="store_true",
                    help="PEŁNE uprawnienia z bypassem. Domyślnie agenci przycięci do HTTP "
                         "(curl/wget), bez narzędzi plikowych.")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--mermaid", action="store_true")
    ap.add_argument("--json")
    args = ap.parse_args()

    app = build_graph()
    if args.mermaid:
        try:
            print(app.get_graph().draw_mermaid())
        except Exception as e:
            print(f"(diagram niedostępny: {e})")
        return

    cfg = {"model": args.model, "max_turns": args.max_turns, "timeout": args.timeout,
           "all_tools": args.full_access, "dry_run": args.dry_run}
    init: AttackState = {"base": args.url, "cfg": cfg, "targets": [], "vectors": [],
                         "triage_meta": {"tokens": 0, "cost": 0.0, "duration_s": 0.0, "turns": 0},
                         "results": [], "started": time.time()}
    try:
        final = app.invoke(init)
    except Exception as e:
        print(f"[!] Graf przerwany wyjątkiem: {e}")
        final = {}
    results = final.get("results", [])
    tmeta = final.get("triage_meta", {"tokens": 0, "cost": 0.0, "duration_s": 0.0, "turns": 0})

    if args.json:
        flags, pwds = [], []
        for r in results:
            flags += r.flags
            pwds += r.passwords
        triage_agent = {"vector": "TRIAGE", "vulnerable": False, "flags": [], "passwords": [],
                        "evidence": "dynamiczny dobór wektorów", "payloads_used": [],
                        "duration_s": tmeta["duration_s"], "tokens": tmeta["tokens"],
                        "cost_usd": tmeta["cost"], "num_turns": tmeta["turns"], "error": ""}
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({
                "target": args.url, "mode": "langgraph",
                "vectors": [v["name"] for v in final.get("vectors", [])],
                "flags": list(dict.fromkeys(flags)),
                "passwords": list(dict.fromkeys(pwds)),
                "total_tokens": sum(r.tokens for r in results) + tmeta["tokens"],
                "total_cost_usd": sum(r.cost_usd for r in results) + tmeta["cost"],
                "agents": [triage_agent] + [r.to_dict() for r in results],
                "findings": [{"vector": r.vector, "extracted": r.flags + r.passwords}
                             for r in results],
            }, fh, ensure_ascii=False, indent=2)
        print(f"\n[*] Raport JSON: {args.json}")


if __name__ == "__main__":
    main()
