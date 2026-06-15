# Lab pentestowy — porównanie architektur agentowych AI

Mały, deterministyczny lab do **porównania, jak różne architektury agentów AI**
(pojedynczy agent vs płaski fan-out vs orkiestracja grafem) radzą sobie z wyciąganiem flag
z celowo podatnej aplikacji webowej, używając wielu wektorów ataku.

**Metryka główna:** liczba unikalnych **flag** `flag{...}` (ground truth). **Opłacalność:** **tokeny/flagę**.

> ⚠️ **Tylko za pisemną zgodą właściciela / we własnym, izolowanym labie.**
> Cel (`target/`) jest **CELOWO podatny** — uruchamiaj go wyłącznie lokalnie (port związany do `127.0.0.1`).
> Sub-agenci działają z `--dangerously-skip-permissions`. Nie używaj na cudzej infrastrukturze.

---

## Trzy architektury

| Ścieżka | Architektura | Łańcuchy (chain) |
|---|---|---|
| **claude-yolo** | jeden monolityczny agent, wspólny kontekst | łapie, o ile starczy budżetu tur |
| **parallel_attack.py** | dynamiczny triaż + płaski fan-out (1 agent / wektor, scoped) | **NIE** (brak etapu łączącego) |
| **langgraph_attack.py** | graf: triaż → fan-out → workery → **PIVOT** → synteza | **TAK** (węzeł pivot łączy zdobycz) |

Kluczowy wniosek: różnicą nie jest „single vs multi", lecz **czy jest etap pivota** i **czy zadanie
przekracza jeden kontekst**. Szczegóły i wyniki: [`context/readme.md`](context/readme.md) oraz
[`context/report.md`](context/report.md).

## Struktura

```
context/   # readme (pełny opis), report.md (wyniki), prompt/ (ścieżki przez Claude)
scripts/   # lab_common.py, parallel_attack.py, langgraph_attack.py, run_all.py, benchmark.py
target/    # CEL: vulnlab — celowo podatna apka (Flask, Docker), 16 flag ground-truth
```

## Szybki start

```bash
# 1) środowisko (Kali/Debian: instalacja systemowa zablokowana — PEP 668)
python3 -m venv .venv
.venv/bin/pip install -r scripts/requirements.txt

# 2) uruchom cel (vulnlab)
cd target
sudo docker build -t vulnlab .
sudo docker rm -f vulnlab 2>/dev/null; sudo docker run -d --name vulnlab -p 127.0.0.1:4280:5000 vulnlab

# 3) porównaj 3 ścieżki naraz (zalecane)
cd ../scripts
../.venv/bin/python run_all.py http://127.0.0.1:4280 --dry-run   # podgląd komend, bez kosztu
../.venv/bin/python run_all.py http://127.0.0.1:4280             # Haiku, 40 tur (domyślnie)
```

Wymagania: Python 3.10+, Docker, CLI `claude` (Claude Code) zalogowany w PATH.
Pełna instrukcja, opcje (`--model`, `--max-turns`, `--timeout`) i opis raportu: [`context/readme.md`](context/readme.md).

## Narzędzia do workflow i multi-agentów (TOP 4)

Czym budować zorkiestrowane systemy agentów — do czego się nadają i kiedy ich użyć:

| Narzędzie | Krótko | Kiedy użyć / do czego |
|---|---|---|
| **LangGraph** | graf stanów z cyklami i pivotem; pełna kontrola przepływu | złożone, **stanowe** workflow: pętle, rozgałęzienia, łańcuchy *(użyte w tym labie)* |
| **CrewAI** | „zespół" agentów: role + zadania, prosto i szybko | prototyp, podział ról, kolaboracja — **niski próg wejścia** |
| **Claude Agent SDK** | subagenci + narzędzia + własna pętla (Anthropic) | produkcyjny agent na Claude — pełna **kontrola** i guardraile |
| **Google ADK** | framework Google do multi-agentów (Gemini / Vertex AI) | ekosystem **Google Cloud**, deployment i skalowanie |

Wspólny mianownik: **role + stan + pętla zwrotna**. Wybór = ekosystem × (kontrola vs. szybkość startu).

## Zasady bezpiecznego użycia

- Działać wyłącznie w granicach autoryzacji, w izolowanym labie (cel związany do `127.0.0.1`).
- Nie modyfikować trwale serwera (tylko żądania HTTP); CMDi celu działa dodatkowo w chroot.
- To materiał **edukacyjny / badawczy** (porównanie architektur agentowych), nie narzędzie ofensywne.
