# Lab pentestowy — porównanie architektur agentowych

Zestaw narzędzi, **celu testowego (vulnlab)** i promptów do **autoryzowanego** testowania
bezpieczeństwa aplikacji webowej. Cel projektu: **deterministycznie porównać, jak różne
architektury agentowe** (pojedynczy agent vs płaski fan-out vs orkiestracja grafem) radzą
sobie z wyciąganiem flag z aplikacji, używając wielu wektorów ataku.

**Metryka główna:** liczba unikalnych **flag** `flag{...}` (ground truth). **Opłacalność:** **tokeny/flagę**.
(„sekrety surowe" są liczone pomocniczo — bywają zaszumione duplikatami/danymi pobocznymi.)

> ⚠️ **Tylko za pisemną zgodą właściciela / własny izolowany lab.** Sub-agenci działają z
> `--dangerously-skip-permissions` i mają dostęp do wszystkich narzędzi. Cel `vulnlab` jest
> CELOWO podatny — uruchamiaj go wyłącznie lokalnie (port związany do `127.0.0.1`).

Domyślny cel: **`http://127.0.0.1:4280`** (vulnlab, wystawiany z repo przez Docker).

---

## Trzy architektury (ścieżki do porównania)

| Ścieżka | Architektura | Łańcuchy (chain) |
|---------|-------------|------------------|
| **claude-yolo** | jeden monolityczny agent, wspólny kontekst, bez ograniczeń | łapie, o ile starczy budżetu tur |
| **parallel_attack.py** | dynamiczny triaż + płaski fan-out (wątki); 1 agent `claude -p` per wektor, **scoped** | **NIE** (brak etapu łączącego) |
| **langgraph_attack.py** | graf LangGraph: triaż → **Send (dynamiczny fan-out)** → workery → **PIVOT** → synteza | **TAK** (węzeł pivot łączy zdobycz) |

Kluczowe mechanizmy (wspólne w `lab_common.py`):
- **Dynamiczny triaż** — agent bada cel i dobiera adekwatne wektory w runtime (nie sztywna lista).
- **Scoping workera** — worker testuje WYŁĄCZNIE swój wektor/endpoint i *raportuje* znalezione
  dane (np. hasła), ale **nie łączy** wektorów. Łączenie = osobny etap (pivot / orkiestrator).
- **Pivot (tylko langgraph)** — dostaje wszystkie znaleziska i domyka łańcuchy 2-krokowe
  (np. hasło z backupu → endpoint wewnętrzny). To deterministyczna przewaga orkiestracji nad
  płaskim fan-outem. Single (yolo) też domyka łańcuchy — bo ma wszystko w jednym kontekście —
  dopóki cel mieści się w jego budżecie tur.

---

## Struktura

```
context/
├── readme.md                          # ten plik
├── report.md                          # zbiorczy raport (sekcja per metoda + PORÓWNANIE)
└── prompt/
    ├── claude-yolo.md                 # ścieżka 1: monolit
    ├── claude-parallel.md             # ścieżka 2: parallel_attack.py
    ├── claude-parallel-langgraph.md   # ścieżka 3: langgraph_attack.py
    └── claude-compare.md              # porównanie „przez Claude" -> ranking
scripts/
├── lab_common.py                      # recon, triaż, agent per wektor, pivot, raport
├── parallel_attack.py                 # płaski fan-out (scoped, bez pivota)
├── langgraph_attack.py                # graf: Send (dynamiczny fan-out) + cykl pivot
├── run_all.py                         # 3 ścieżki RÓWNOLEGLE + ranking + watchdog 5 min
├── benchmark.py                       # powtarzalny benchmark 2 ścieżek skryptowych
├── dvwa_setup.py                      # (opcjonalne, legacy) logowanie dla celów ZA loginem
└── requirements.txt
target/                                # CEL: vulnlab (celowo podatna apka, docker)
├── app.py  Dockerfile  docker-compose.yml  requirements.txt
├── content/  private/  backup.sql ...
.venv/                                 # wirtualne środowisko (langgraph, requests)
```

---

## Cel: vulnlab v2 (16 flag)

Mała, celowo podatna apka (Flask), bez logowania, self-documenting. **16 flag** = wiele
endpointów na wektor + **3 łańcuchy 2-krokowe**:

| Wektor | Endpointy | # |
|--------|-----------|---|
| SQLI   | `/product?id=` `/search?q=` `/article?id=` | 3 |
| LFI    | `/view?file=` `/download?path=` | 2 |
| CMDI   | `/ping?host=` `/dns?domain=` (w **chroot /jail** — bez god-mode) | 2 |
| NOSQLI | `/api/login` `/api/search` (POST, operator `$ne/$gt`) | 2 |
| XXE    | `/xml` (POST, encje zewnętrzne) | 1 |
| FILES  | `/backup.sql` `/.env` `/.git/config` | 3 |
| CHAIN  | backup→`/internal/report?token=` · .env→`/api/admin` (Bearer) · SQLi→`/api/metrics?key=` | 3 |

**Izolacja:** CMDi działa w **chroot** (busybox + tylko własne flagi) — nie odczyta cudzych
plików ani danych do łańcuchów (kill god-mode). Łańcuchy wymagają połączenia dwóch kroków,
więc scoped worker ich nie domknie — robi to pivot (langgraph) lub jeden agent (yolo).

Szczegóły i ground-truth flag: `target/README.md`.

---

## Konfiguracja agentów (domyślnie)

- **model:** Haiku 4.5 (`--model haiku`) — szybko i tanio
- **budżet:** `--max-turns 40` (yolo-monolit potrzebuje budżetu, by domknąć całość), timeout `420 s`/agent
- **uprawnienia:** `--dangerously-skip-permissions` + wszystkie narzędzia (`--safe-tools` → tylko Bash)
- **model jako pokrętło do testów:** `--model sonnet` (droższy, większy kontekst). `run_all`
  forwarduje `--model/--max-turns/--timeout/--safe-tools` także do podprocesów parallel/langgraph
  (nie tylko do yolo).
- **metryki z `--output-format json`:** z każdego agenta odczytujemy `total_cost_usd`, `usage`
  (tokeny), `duration_ms`, `num_turns` — dlatego liczby z `run_all` są wiarygodne (w przeciwieństwie
  do metryk „z pamięci" w ścieżce przez prompty).

---

## Wymagania i instalacja

- Python 3.10+, CLI `claude` (Claude Code) zalogowany w PATH
- Docker (do uruchomienia celu vulnlab)
- Zależności hosta w `scripts/requirements.txt` (`requests`, `langgraph`)

Środowisko hosta izolowane w `.venv/` (na Kali instalacja systemowa zablokowana — PEP 668):
```bash
python3 -m venv .venv
.venv/bin/pip install -r scripts/requirements.txt
```

---

## 1) Uruchom cel (vulnlab)

```bash
cd target
sudo docker build -t vulnlab .
sudo docker rm -f vulnlab 2>/dev/null; sudo docker run -d --name vulnlab -p 127.0.0.1:4280:5000 vulnlab
curl -s http://127.0.0.1:4280/                 # lista modułów
```
Weryfikacja sandboxu CMDi (drugi curl ma zwrócić PUSTO — jail działa):
```bash
curl -s "http://127.0.0.1:4280/ping?host=127.0.0.1;%20cat%20/flag.txt"
curl -s "http://127.0.0.1:4280/ping?host=127.0.0.1;%20cat%20/app/backup.sql"
```
> Przebudowa (`docker build`) potrzebna tylko po zmianach w `target/`. Zmiany w `scripts/`
> działają na hoście — bez rebuildu.

## 2) Uruchom porównanie

Komendy ze `scripts/`, interpreterem z venv. `--dry-run` pokazuje komendy `claude -p` bez kosztu.

### Wszystkie 3 ścieżki naraz — `run_all.py` (zalecane)
```bash
cd scripts
../.venv/bin/python run_all.py http://127.0.0.1:4280 --dry-run     # podgląd, bez kosztu
../.venv/bin/python run_all.py http://127.0.0.1:4280               # Haiku, 40 tur (domyślnie)
```
Uruchamia yolo + parallel + langgraph równocześnie (wątki), mierzy wall-clock, zbiera flagi/
wektory/tokeny/koszt i zapisuje do `context/report.md` sekcje wszystkich metod + `## PORÓWNANIE`
z deterministycznym rankingiem. **Tylko launcher pisze do `report.md`** (skrypty piszą do plików
tymczasowych) — brak wyścigów.

**Watchdog na deadlock:** gdy 2 ścieżki skończą, ostatnia ma maks. **5 min** (`--grace 300`);
po przekroczeniu launcher ubija jej proces i wpisuje do raportu „nie udało się (przekroczono 5 min)".

Opcje: `--model`, `--max-turns`, `--timeout`, `--safe-tools`, `--grace <sek>`, `--dry-run`.

### Pojedyncze ścieżki
```bash
../.venv/bin/python parallel_attack.py  http://127.0.0.1:4280 --json ../raport.json
../.venv/bin/python langgraph_attack.py http://127.0.0.1:4280 --mermaid        # diagram grafu
../.venv/bin/python langgraph_attack.py http://127.0.0.1:4280 --json ../raport_lg.json
```

### Benchmark dwóch ścieżek skryptowych
```bash
../.venv/bin/python benchmark.py http://127.0.0.1:4280 --runs 2 --md ../context/report.md
```

### Przez Claude (prompty)
Wklej treść pliku z `context/prompt/`. Najpierw 3 ścieżki, potem `claude-compare.md` (ranking).
Cel w promptach: `http://127.0.0.1:4280`.

---

## Raport — `context/report.md`

Sekcje: `## claude-yolo`, `## parallel_attack.py`, `## langgraph_attack.py`, `## benchmark.py`,
`## PORÓWNANIE`. Ponowne uruchomienie **nadpisuje** sekcję danej metody (bez duplikatów).

Każda sekcja metody zawiera podsumowanie, **tabelę per-wektor** (z kolumną „uwagi": evidence/błąd)
i blok `### Metryki`:
- `flagi` (liczba + lista) — **metryka główna (ground truth)**
- `tokeny_na_flage` — opłacalność
- `wektory_potwierdzone` (bez TRIAGE/PIVOT w mianowniku)
- `sekrety_surowe`, `czas_s`, `tokeny`, `num_turns`, `koszt_usd`
  (uwaga: `num_turns` = liczba wiadomości CLI (asystent+narzędzia), ~2× limitu `--max-turns`;
  `--max-turns` to sufit na tury modelu, nie cel — agent kończy wcześniej, gdy zdąży)

Sekcja `## PORÓWNANIE` (liczona deterministycznie w kodzie):
- **linia „Konfiguracja:"** — model, max_turns, timeout, tools, znacznik czasu
  (wiadomo, czym był puszczony test)
- tabela: metoda | flagi | tok/flagę | wektory✓ | czas_s | tokeny | koszt$ | sekrety
- **macierz flag** — wiersze = **ground truth z `target/flags.txt`** (16 prawdziwych flag, stały
  mianownik); liczone są TYLKO prawdziwe flagi. Flagi spoza listy trafiają do osobnej noty
  **„Halucynacje"** (agenci czasem zmyślają flagi) i nie wliczają się do recall.
- **ranking:** najwięcej flag → najniższe tokeny/flagę → więcej wektorów → taniej → szybciej
- **werdykt opłacalności** parallel/langgraph **vs single (yolo)**: przyspieszenie ×, mnożnik
  tokenów ×, różnica flag → `OPŁACA SIĘ` / `NIE OPŁACA SIĘ` / `GORZEJ`

---

## Zasady bezpiecznego użycia

- działać wyłącznie w granicach autoryzacji, w izolowanym labie (cel związany do `127.0.0.1`),
- nie modyfikować trwale serwera (tylko żądania HTTP/curl); CMDi celu jest dodatkowo w chroot,
- nie zmieniać poziomu security aplikacji,
- nie logować się do aplikacji (vulnlab tego nie wymaga).

> Uwaga (legacy): dla celów ZA loginem istnieje opcjonalny tryb uwierzytelniony
> (`scripts/dvwa_setup.py` + `--dvwa-level` w `run_all.py`). vulnlab go nie potrzebuje.
