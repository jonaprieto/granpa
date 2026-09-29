#!/usr/bin/env python3
"""granpa: book several Gran Pared climbing slots from the shell.

granpa login [URL]                Google sign-in: run, sign in, then rerun with the final URL
granpa slots [DATE...]            open slots, DATE = MM-DD or YYYY-MM-DD (default today)
granpa book [--dry-run] SLOT...   SLOT = MM-DD@HH, MM-DD@HH:MM or YYYY-MM-DDTHH:MM (Bogota time)
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import date, datetime, timezone
from zoneinfo import ZoneInfo

SUPABASE_URL = "https://auth.granpared.com"
# Publishable (anon) key shipped in the web app's JS bundle; not a secret.
SUPABASE_KEY = "sb_publishable_OeKzIUzZWCTHex_pz094Ww_R46VOt31"
SITE_URL = "https://app.granpared.com/users"
SESSION_PATH = os.path.expanduser("~/.config/granpa/session.json")
PENDING_PATH = os.path.expanduser("~/.config/granpa/pending")
UTC = timezone.utc
BOGOTA = ZoneInfo("America/Bogota")


class GranpaError(Exception):
    pass


# --- HTTP -------------------------------------------------------------------


def request(method, url, headers=None, body=None):
    """Return (status, parsed JSON). HTTP errors are returned, network errors raise."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, _parse(r.read())
    except urllib.error.HTTPError as e:
        with e:
            return e.code, _parse(e.read())
    except urllib.error.URLError as e:
        raise GranpaError(f"network error: {e.reason}") from None
    except (http.client.HTTPException, OSError) as e:  # truncated body, reset, timeout
        raise GranpaError(f"network error: {type(e).__name__}: {e}") from None


def _parse(raw):
    text = raw.decode(errors="replace")
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except ValueError:
        return {"message": text.strip()[:300]}


def _message(data):
    if isinstance(data, dict):
        for k in ("message", "error_description", "msg", "error"):
            if data.get(k):
                return str(data[k])
    return json.dumps(data)


def _headers(token=None):
    h = {"apikey": SUPABASE_KEY}
    if token:
        h["Authorization"] = "Bearer " + token
    return h


def _call(what, url, body, token=None):
    status, data = request("POST", url, headers=_headers(token), body=body)
    if not 200 <= status < 300:
        raise GranpaError(f"{what} failed ({status}): {_message(data)}")
    return data


# --- auth -------------------------------------------------------------------


def pkce_verifier():
    return secrets.token_urlsafe(48)


def pkce_challenge(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def authorize_url(redirect_to, challenge):
    q = urllib.parse.urlencode(
        {
            "provider": "google",
            "redirect_to": redirect_to,
            "code_challenge": challenge,
            "code_challenge_method": "s256",
        }
    )
    return f"{SUPABASE_URL}/auth/v1/authorize?{q}"


def extract_code(url):
    q = urllib.parse.parse_qs(urllib.parse.urlparse(url.strip()).query)
    if "error" in q:
        raise GranpaError(
            "sign-in failed: " + q.get("error_description", q["error"])[0]
        )
    if "code" not in q:
        raise GranpaError("no ?code= in that URL")
    return q["code"][0]


def _session(data, old=None):
    return {
        "access_token": data["access_token"],
        "refresh_token": data["refresh_token"],
        "expires_at": int(time.time()) + int(data["expires_in"]),
        "user": data.get("user") or (old or {}).get("user"),
    }


def exchange_code(code, verifier):
    url = SUPABASE_URL + "/auth/v1/token?grant_type=pkce"
    return _session(
        _call("sign-in", url, {"auth_code": code, "code_verifier": verifier})
    )


def needs_refresh(session, now):
    return session["expires_at"] - now <= 60


def save_session(session, path=SESSION_PATH):
    _write_private(path, json.dumps(session))


def _write_private(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


def load_session(path=SESSION_PATH):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def access_token(path=SESSION_PATH, now=None):
    """Return a session whose access token is valid, refreshing it if needed."""
    s = load_session(path)
    if s is None:
        raise GranpaError("not logged in; run `granpa login`")
    if not needs_refresh(s, time.time() if now is None else now):
        return s
    url = SUPABASE_URL + "/auth/v1/token?grant_type=refresh_token"
    try:
        new = _session(_call("refresh", url, {"refresh_token": s["refresh_token"]}), s)
    except GranpaError as e:
        raise GranpaError(f"{e}; run `granpa login`") from None
    save_session(new, path)
    return new


def login(url=None):
    """Step 1 (no url): save a verifier, open Google sign-in. Step 2: finish with the URL
    the browser ended on. Two steps because Supabase only redirects back to the website."""
    if url is None:
        verifier = pkce_verifier()
        _write_private(PENDING_PATH, verifier)
        auth = authorize_url(SITE_URL, pkce_challenge(verifier))
        webbrowser.open(auth)
        print("Sign in with Google in the browser (or open this URL):\n" + auth)
        print("Then copy the URL you land on and run:\n  granpa login '<that URL>'")
        return
    code = extract_code(url)
    try:
        with open(PENDING_PATH) as f:
            verifier = f.read().strip()
    except FileNotFoundError:
        raise GranpaError("no login in progress; run `granpa login` first") from None
    session = exchange_code(code, verifier)
    save_session(session, SESSION_PATH)
    os.remove(PENDING_PATH)
    print("Logged in as " + ((session.get("user") or {}).get("email") or "unknown"))


# --- slots ------------------------------------------------------------------


def today():
    return datetime.now(BOGOTA).date()


def _resolve_year(month, day, today_, year=None):
    try:
        d = date(year or today_.year, month, day)
        if year is None and d < today_:
            d = date(today_.year + 1, month, day)
    except ValueError as e:
        raise GranpaError(str(e)) from None
    if d < today_:
        raise GranpaError(f"{d} is in the past")
    return d


def parse_day(spec, today_):
    m = re.fullmatch(r"(?:(\d{4})-)?(\d{2})-(\d{2})", spec)
    if not m:
        raise GranpaError(f"bad date {spec!r}, use MM-DD or YYYY-MM-DD")
    year = int(m[1]) if m[1] else None
    return _resolve_year(int(m[2]), int(m[3]), today_, year).isoformat()


def parse_slot(spec, today_):
    m = re.fullmatch(r"(\d{2})-(\d{2})@(\d{1,2})(?::(\d{2}))?", spec) or re.fullmatch(
        r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})", spec
    )
    if not m:
        raise GranpaError(
            f"bad slot {spec!r}, use MM-DD@HH, MM-DD@HH:MM or YYYY-MM-DDTHH:MM"
        )
    if "@" in spec:
        year, month, day, hour, minute = (
            None,
            int(m[1]),
            int(m[2]),
            int(m[3]),
            int(m[4] or 0),
        )
    else:
        year, month, day, hour, minute = (int(g) for g in m.groups())
    if hour > 23 or minute not in (0, 20, 40):
        raise GranpaError(f"bad slot {spec!r}: slots start at :00, :20 or :40")
    d = _resolve_year(month, day, today_, year)
    return datetime(d.year, d.month, d.day, hour, minute, tzinfo=BOGOTA)


def get_availability(token, day):
    return (
        _call(
            "get_availability",
            SUPABASE_URL + "/rest/v1/rpc/get_availability",
            {"p_date": day},
            token,
        )
        or []
    )


def format_slots(rows):
    open_ = [r for r in rows if r["is_available"]]
    if not open_:
        return "  no open slots"
    return "\n".join(
        f"  {r['slot_start_local'][11:16]}  {r['available_count']} left" for r in open_
    )


# --- book -------------------------------------------------------------------


def _check_open(session, slot, days):
    day = slot.date().isoformat()
    if day not in days:
        days[day] = get_availability(session["access_token"], day)
    row = next(
        (r for r in days[day] if datetime.fromisoformat(r["slot_start"]) == slot), None
    )
    if row is None:
        return {"slot": slot, "ok": False, "error": "no such slot"}
    if not row["is_available"]:
        return {"slot": slot, "ok": False, "error": "full"}
    return {"slot": slot, "ok": True, "left": row["available_count"]}


def profile_id(session):
    """Booking profile (profiles.id), which differs from the auth user id."""
    q = urllib.parse.urlencode({"select": "id", "auth_user_id": "eq." + session["user"]["id"]})
    status, data = request("GET", f"{SUPABASE_URL}/rest/v1/profiles?{q}", headers=_headers(session["access_token"]))
    if not 200 <= status < 300:
        raise GranpaError(f"profile lookup failed ({status}): {_message(data)}")
    if not data:
        raise GranpaError("no Gran Pared profile for this login")
    return data[0]["id"]


def _reserve(session, slot, profile):
    body = {"p_start_at": slot.astimezone(UTC).isoformat(), "p_participant_profile_id": profile, "p_dependent_ids": []}
    _call("booking", SUPABASE_URL + "/rest/v1/rpc/create_reservations_batch", body, session["access_token"])
    return {"slot": slot, "ok": True}


def book(session, slots, dry_run=False):
    slots = list(dict.fromkeys(slots))  # dedupe, keep order
    days, profile = {}, None
    if not dry_run:
        try:
            profile = profile_id(session)
        except GranpaError as e:
            return [{"slot": slot, "ok": False, "error": str(e)} for slot in slots]
    results = []
    for slot in slots:
        try:
            results.append(_check_open(session, slot, days) if dry_run else _reserve(session, slot, profile))
        except GranpaError as e:
            results.append({"slot": slot, "ok": False, "error": str(e)})
    return results


def format_result(r, dry_run=False):
    when = f"{r['slot'].astimezone(BOGOTA):%Y-%m-%d %H:%M}"
    if not r["ok"]:
        return f"{when}  FAILED: {r['error']}"
    return f"{when}  open ({r.get('left', '?')} left)" if dry_run else f"{when}  booked"


# --- CLI --------------------------------------------------------------------


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="granpa", description="Book Gran Pared climbing slots."
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    lg = sub.add_parser("login", help="sign in with Google (run, then run again with the final URL)")
    lg.add_argument("url", nargs="?", help="URL the browser ended on after signing in")
    s = sub.add_parser("slots", help="list open slots")
    s.add_argument("days", nargs="*", metavar="DATE")
    b = sub.add_parser("book", help="book one or more slots")
    b.add_argument("--dry-run", action="store_true", help="only check availability")
    b.add_argument("slots", nargs="+", metavar="SLOT")
    try:
        args = p.parse_args(argv)
    except SystemExit as e:
        return e.code

    try:
        if args.cmd == "login":
            login(args.url)
            return 0
        t = today()
        try:
            if args.cmd == "slots":
                wanted = [parse_day(d, t) for d in args.days] or [t.isoformat()]
            else:
                wanted = [parse_slot(x, t) for x in args.slots]
        except GranpaError as e:
            print(f"granpa: {e}", file=sys.stderr)
            return 2
        session = access_token()
        if args.cmd == "slots":
            for day in wanted:
                print(day)
                print(format_slots(get_availability(session["access_token"], day)))
            return 0
        results = book(session, wanted, dry_run=args.dry_run)
        for r in results:
            print(format_result(r, args.dry_run))
        return 0 if all(r["ok"] for r in results) else 1
    except GranpaError as e:
        print(f"granpa: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
