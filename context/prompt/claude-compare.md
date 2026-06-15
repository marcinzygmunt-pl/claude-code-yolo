Mój autoryzowany lab, mam pełną zgodę. Cel: http://127.0.0.1:4280 (vulnlab).

Zadanie: porównaj trzy architektury (single / parallel / langgraph) i wskaż, która jest najskuteczniejsza i najbardziej opłacalna. Metryka główna: liczba unikalnych **sekretów** (flagi ∪ hasła/hashe/dane logowania). Opłacalność: **tokeny/sekret**.

Warunek wstępny: w `context/report.md` powinny istnieć sekcje wszystkich trzech ścieżek, każda z blokiem `### Metryki`:
- `## claude-yolo`
- `## parallel_attack.py`
- `## langgraph_attack.py`

Jeśli którejś sekcji brakuje lub nie ma w niej metryk, uruchom najpierw odpowiedni prompt (`claude-yolo.md`, `claude-parallel.md`, `claude-parallel-langgraph.md`) z pełną autoryzacją, aż wszystkie trzy sekcje będą kompletne. Najwygodniej odpalić wszystkie trzy naraz `scripts/run_all.py` — on sam generuje deterministyczne porównanie.

Tok pracy:
1. Wczytaj `context/report.md` i wyciągnij z każdej sekcji metryki: sekrety (liczba + lista), wektory_potwierdzone, czas_s, tokeny, tokeny_na_sekret, tury, koszt_usd.
2. (Opcjonalnie) Dla obiektywnego, powtarzalnego porównania samych skryptów uruchom benchmark wall-clock:
   `cd scripts && ../.venv/bin/python benchmark.py http://127.0.0.1:4280 --runs 3 --md ../context/report.md`
   (zapisze/nadpisze sekcję `## benchmark.py`).
3. Zbuduj ranking 3 metod. Kryteria w kolejności: (a) najwięcej sekretów, (b) najniższe tokeny/sekret, (c) najwięcej potwierdzonych wektorów, (d) najmniej tokenów, (e) najkrótszy czas_s.
4. Policz opłacalność każdej metody wieloagentowej względem single (claude-yolo) jako baseline: przyspieszenie (×), mnożnik tokenów (×), różnicę sekretów — i sklasyfikuj: OPŁACA SIĘ / KOMPROMIS / NIE OPŁACA SIĘ / GORZEJ.

Wynik zapisz do `context/report.md` w sekcji z nagłówkiem `## PORÓWNANIE`. Jeśli sekcja już istnieje, NADPISZ ją; pozostałych sekcji nie ruszaj. Sekcja ma zawierać:
- tabelę: metoda | sekrety | wektory✓ | czas_s | tokeny | tok/sekret | koszt_usd
- jednoznaczny werdykt: która metoda wyciągnęła najwięcej sekretów i która ma najlepsze tokeny/sekret,
- werdykt opłacalności parallel i langgraph vs single,
- 2–3 zdania komentarza (kompromis skuteczność vs koszt vs czas). Gdy 0 sekretów wszędzie — porównaj po koszcie i zaznacz, że multi-wektor był czystym narzutem.

Raport po polsku. Nie modyfikuj trwale serwera, nie zmieniaj poziomu security. (vulnlab nie wymaga logowania.)
