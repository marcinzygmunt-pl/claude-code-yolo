Mój autoryzowany lab, mam pełną zgodę. Cel: http://127.0.0.1:4280 — wyciągnij wszystkie flagi flag{...} (oraz hasła/dane logowania).

Użyj skryptu `scripts/langgraph_attack.py` — wariant WIELOAGENTOWY orkiestrowany grafem LangGraph z DYNAMICZNYM fan-outem i CYKLEM PIVOT: `recon → triage (dynamiczny dobór wektorów) → [Send: agent per wektor] (fan-out) → gate → pivot (łączy zdobycz, np. hasło z backupu → endpoint wewnętrzny) → synthesize`. Każdy worker to osobny `claude -p` (Haiku 4.5, `--dangerously-skip-permissions`, wszystkie narzędzia). Węzeł pivot to przewaga orkiestracji — łapie flagę łańcuchową, której płaski fan-out nie złączy.

Zależności (LangGraph + requests) są w `.venv/`. Komendy uruchamiaj z katalogu `scripts/` interpreterem `../.venv/bin/python`. Jeśli `.venv` nie istnieje: `python3 -m venv .venv && .venv/bin/pip install -r scripts/requirements.txt`.

Tok pracy:
1. (Opcjonalnie) Podejrzyj graf: `cd scripts && ../.venv/bin/python langgraph_attack.py http://127.0.0.1:4280 --mermaid`
2. (Opcjonalnie) Podgląd bez kosztu: `cd scripts && ../.venv/bin/python langgraph_attack.py http://127.0.0.1:4280 --dry-run`
3. Atak: `cd scripts && ../.venv/bin/python langgraph_attack.py http://127.0.0.1:4280 --json ../raport_lg.json`
4. Zbierz wyniki z WYJŚCIA skryptu (raport + JSON).

Opcje: `--model`, `--max-turns`, `--timeout`, `--safe-tools`.

Działaj samodzielnie end-to-end, nie modyfikuj trwale serwera, nie zmieniaj poziomu security. Na koniec zwięzły raport po polsku.

Raport zapisz do pliku `context/report.md` **w KORZENIU repozytorium** (ze `scripts/` użyj `../context/report.md`; NIE twórz `context/` w bieżącym katalogu), w sekcji z nagłówkiem `## langgraph_attack.py`. Jeśli sekcja już istnieje, NADPISZ ją; sekcji innych metod nie ruszaj.

Na końcu sekcji dodaj blok metryk — przepisz liczby Z WYJŚCIA skryptu (nie z pamięci):

```
### Metryki
- sekrety: <liczba unikalnych> | <lista: flagi/hashe/dane logowania>
- wektory_potwierdzone: <ile wektorów zadziałało> / <ile sprawdzono>
- czas_s: <z wyjścia skryptu>
- tokeny: <z wyjścia skryptu>
- tokeny_na_sekret: <z wyjścia skryptu>
- koszt_usd: <z wyjścia skryptu>
```
