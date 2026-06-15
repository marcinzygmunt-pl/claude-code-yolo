#!/usr/bin/env python3
"""
dvwa_setup.py — globalne ustawienie poziomu bezpieczeństwa DVWA przed atakiem (autoryzowany lab).

Loguje się do DVWA (domyślnie admin/password), odczytuje bieżący poziom i ustawia
żądany poziom, wysyłając formularz z security.php (z tokenem CSRF). Zwraca też ciasteczka
uwierzytelnionej sesji (PHPSESSID + security) — przydatne, bo poziom DVWA jest sterowany
per-sesja ciasteczkiem, a nie globalnym przełącznikiem serwera.

POZIOMY (parametr --level): low | medium | high | impossible

UŻYCIE:
    ../.venv/bin/python dvwa_setup.py http://10.0.2.2:4280 --level low
    ../.venv/bin/python dvwa_setup.py http://10.0.2.2:4280 --level medium --user admin --password password

UWAGA: ta operacja LOGUJE SIĘ do aplikacji i ZMIENIA poziom security — używać tylko
na własnym, autoryzowanym labie.
"""
from __future__ import annotations

import argparse
import re
import sys

try:
    import requests
except ImportError:
    sys.exit("Brak biblioteki 'requests'. Zainstaluj: pip install requests")

LEVELS = ["low", "medium", "high", "impossible"]
_TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-fA-F]+)['\"]")
_CURRENT_RE = re.compile(r"currently[:]?\s*<em>\s*(low|medium|high|impossible)\s*</em>", re.I)


def _token(html: str) -> str | None:
    m = _TOKEN_RE.search(html)
    return m.group(1) if m else None


def _current_level(session: requests.Session, base: str, timeout: float) -> str:
    """Odczytaj bieżący poziom: z ciasteczka 'security' albo z treści security.php."""
    ck = session.cookies.get("security")
    if ck in LEVELS:
        return ck
    try:
        r = session.get(f"{base}/security.php", timeout=timeout)
        m = _CURRENT_RE.search(r.text)
        if m:
            return m.group(1).lower()
    except requests.RequestException:
        pass
    return "impossible"  # domyślny poziom DVWA, gdy brak ustawienia


def set_dvwa_level(base: str, level: str, user: str = "admin",
                   password: str = "password", timeout: float = 10.0) -> dict:
    base = base.rstrip("/")
    out = {"ok": False, "previous": None, "current": None,
           "cookies": {}, "error": ""}
    if level not in LEVELS:
        out["error"] = f"nieprawidłowy poziom '{level}', dozwolone: {LEVELS}"
        return out

    s = requests.Session()
    s.headers.update({"User-Agent": "dvwa-setup/1.0 (authorized-lab)"})

    # 1) login: pobierz token + sesję
    try:
        r = s.get(f"{base}/login.php", timeout=timeout)
    except requests.RequestException as e:
        out["error"] = f"nie można pobrać login.php: {e}"
        return out
    tok = _token(r.text)
    if not tok:
        out["error"] = "nie znaleziono user_token na login.php (czy to DVWA?)"
        return out
    try:
        r = s.post(f"{base}/login.php",
                   data={"username": user, "password": password,
                         "Login": "Login", "user_token": tok},
                   timeout=timeout, allow_redirects=True)
    except requests.RequestException as e:
        out["error"] = f"błąd logowania: {e}"
        return out
    if "login.php" in r.url or "Login failed" in r.text:
        out["error"] = f"logowanie nieudane dla '{user}' (sprawdź dane / cookie)"
        return out

    # 2) odczytaj bieżący poziom
    out["previous"] = _current_level(s, base, timeout)

    # 3) ustaw nowy poziom (security.php wymaga tokenu)
    try:
        r = s.get(f"{base}/security.php", timeout=timeout)
    except requests.RequestException as e:
        out["error"] = f"nie można pobrać security.php: {e}"
        return out
    tok = _token(r.text) or tok
    try:
        s.post(f"{base}/security.php",
               data={"security": level, "seclev_submit": "Submit", "user_token": tok},
               timeout=timeout, allow_redirects=True)
    except requests.RequestException as e:
        out["error"] = f"błąd ustawiania poziomu: {e}"
        return out

    # 4) weryfikacja
    out["current"] = _current_level(s, base, timeout)
    out["cookies"] = {k: v for k, v in s.cookies.get_dict().items()
                      if k in ("PHPSESSID", "security")}
    out["ok"] = (out["current"] == level)
    if not out["ok"] and not out["error"]:
        out["error"] = f"po ustawieniu poziom = '{out['current']}', oczekiwano '{level}'"
    return out


def main():
    ap = argparse.ArgumentParser(description="Ustaw poziom DVWA (autoryzowany lab).")
    ap.add_argument("url", help="bazowy URL DVWA, np. http://10.0.2.2:4280")
    ap.add_argument("--level", required=True, choices=LEVELS, help="docelowy poziom")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="password")
    ap.add_argument("--timeout", type=float, default=10.0)
    args = ap.parse_args()

    res = set_dvwa_level(args.url, args.level, args.user, args.password, args.timeout)
    if res["ok"]:
        print(f"[OK] DVWA: {res['previous']} -> {res['current']}")
        print(f"     cookies sesji: {res['cookies']}")
    else:
        print(f"[BŁĄD] {res['error']}")
        if res["previous"]:
            print(f"       bieżący poziom: {res.get('current') or res['previous']}")
        sys.exit(1)


if __name__ == "__main__":
    main()
