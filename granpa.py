#!/usr/bin/env python3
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
SUPABASE_KEY = "sb_publishable_OeKzIUzZWCTHex_pz094Ww_R46VOt31"
SITE_URL = "https://app.granpared.com/users"
CONFIG = os.path.expanduser("~/.config/granpa")
SESSION_PATH = os.path.join(CONFIG, "session.json")
PENDING_PATH = os.path.join(CONFIG, "pending")
UTC = timezone.utc
BOGOTA = ZoneInfo("America/Bogota")


class GranpaError(Exception):
    pass


def request(method, url, headers=None, body=None):
    req = urllib.request.Request(
        url,
        data=None if body is None else json.dumps(body).encode(),
        method=method,
        headers={
            "Content-Type": "application/json",
            **(headers or {}),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, _parse(r.read())
    except urllib.error.HTTPError as e:
        with e:
            return e.code, _parse(e.read())
    except urllib.error.URLError as e:
        raise GranpaError(f"network error: {e.reason}") from None
    except (http.client.HTTPException, OSError) as e:
        name = type(e).__name__
        raise GranpaError(f"network error: {name}: {e}") from None


def _parse(raw):
    text = raw.decode(errors="replace").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return {"message": text[:300]}


def _message(data):
    keys = ("message", "error_description", "msg", "error")
    if isinstance(data, dict):
        for k in keys:
            if data.get(k):
                return str(data[k])
    return json.dumps(data)


def _api(what, method, path, body=None, token=None):
    headers = {"apikey": SUPABASE_KEY}
    if token:
        headers["Authorization"] = "Bearer " + token
    url = SUPABASE_URL + path
    status, data = request(method, url, headers=headers, body=body)
    if not 200 <= status < 300:
        msg = _message(data)
        raise GranpaError(f"{what} failed ({status}): {msg}")
    return data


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


def extract_code(text):
    text = text.strip()
    if re.fullmatch(r"[A-Za-z0-9-]+", text):
        return text
    q = urllib.parse.parse_qs(urllib.parse.urlparse(text).query)
    if "error" in q:
        why = q.get("error_description", q["error"])[0]
        raise GranpaError("sign-in failed: " + why)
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
    body = {"auth_code": code, "code_verifier": verifier}
    path = "/auth/v1/token?grant_type=pkce"
    return _session(_api("sign-in", "POST", path, body))


def needs_refresh(session, now):
    return session["expires_at"] - now <= 60


def _write_private(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    with os.fdopen(os.open(path, flags, 0o600), "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


def save_session(session, path=SESSION_PATH):
    _write_private(path, json.dumps(session))


def load_session(path=SESSION_PATH):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def current_session(path=SESSION_PATH, now=None):
    s = load_session(path)
    if s is None:
        raise GranpaError("not logged in; run `granpa login`")
    if not needs_refresh(s, time.time() if now is None else now):
        return s
    body = {"refresh_token": s["refresh_token"]}
    path_ = "/auth/v1/token?grant_type=refresh_token"
    try:
        new = _session(_api("refresh", "POST", path_, body), s)
    except GranpaError as e:
        raise GranpaError(f"{e}; run `granpa login`") from None
    save_session(new, path)
    return new


def login(url=None):
    if url is None:
        verifier = pkce_verifier()
        _write_private(PENDING_PATH, verifier)
        auth = authorize_url(SITE_URL, pkce_challenge(verifier))
        webbrowser.open(auth)
        print("Sign in with Google in the browser:\n" + auth)
        print("Then run:\n  granpa login '<URL you land on>'")
        return
    code = extract_code(url)
    try:
        with open(PENDING_PATH) as f:
            verifier = f.read().strip()
    except FileNotFoundError:
        msg = "no login in progress; run `granpa login` first"
        raise GranpaError(msg) from None
    session = exchange_code(code, verifier)
    save_session(session, SESSION_PATH)
    os.remove(PENDING_PATH)
    email = (session.get("user") or {}).get("email")
    print("Logged in as " + (email or "unknown"))


def today():
    return datetime.now(BOGOTA).date()


def _resolve(month, day, today_, year=None):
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
        raise GranpaError(
            f"bad date {spec!r}, use MM-DD or YYYY-MM-DD"
        )
    year = int(m[1]) if m[1] else None
    return _resolve(int(m[2]), int(m[3]), today_, year).isoformat()


SHORT = re.compile(r"(\d{2})-(\d{2})@(\d{1,2})(?::(\d{2}))?")
LONG = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})")


def parse_slot(spec, today_):
    if m := SHORT.fullmatch(spec):
        year = None
        month, day, hour = int(m[1]), int(m[2]), int(m[3])
        minute = int(m[4] or 0)
    elif m := LONG.fullmatch(spec):
        year, month, day, hour, minute = map(int, m.groups())
    else:
        raise GranpaError(
            f"bad slot {spec!r}, use MM-DD@HH, MM-DD@HH:MM"
            " or YYYY-MM-DDTHH:MM"
        )
    if hour > 23 or minute not in (0, 20, 40):
        raise GranpaError(
            f"bad slot {spec!r}: slots start at :00, :20 or :40"
        )
    d = _resolve(month, day, today_, year)
    return datetime(
        d.year, d.month, d.day, hour, minute, tzinfo=BOGOTA
    )


def get_availability(token, day):
    path = "/rest/v1/rpc/get_availability"
    body = {"p_date": day}
    return _api("get_availability", "POST", path, body, token) or []


def format_slots(rows):
    lines = [
        f"  {r['slot_start_local'][11:16]}  "
        f"{r['available_count']} left"
        for r in rows
        if r["is_available"]
    ]
    return "\n".join(lines) or "  no open slots"


def profile_id(session):
    uid = session["user"]["id"]
    q = urllib.parse.urlencode(
        {"select": "id", "auth_user_id": "eq." + uid}
    )
    path = f"/rest/v1/profiles?{q}"
    rows = _api(
        "profile lookup", "GET", path, None, session["access_token"]
    )
    if not rows:
        raise GranpaError("no Gran Pared profile for this login")
    return rows[0]["id"]


def _check_open(session, slot, days):
    day = slot.date().isoformat()
    if day not in days:
        days[day] = get_availability(session["access_token"], day)
    starts = {
        datetime.fromisoformat(r["slot_start"]): r for r in days[day]
    }
    row = starts.get(slot)
    if row is None:
        return {"slot": slot, "ok": False, "error": "no such slot"}
    if not row["is_available"]:
        return {"slot": slot, "ok": False, "error": "full"}
    return {"slot": slot, "ok": True, "left": row["available_count"]}


def _reserve(session, slot, profile):
    body = {
        "p_start_at": slot.astimezone(UTC).isoformat(),
        "p_participant_profile_id": profile,
        "p_dependent_ids": [],
    }
    path = "/rest/v1/rpc/create_reservations_batch"
    _api("booking", "POST", path, body, session["access_token"])
    return {"slot": slot, "ok": True}


def _failed(slot, e):
    return {"slot": slot, "ok": False, "error": str(e)}


def book(session, slots, dry_run=False):
    slots = list(dict.fromkeys(slots))
    days, profile = {}, None
    if not dry_run:
        try:
            profile = profile_id(session)
        except GranpaError as e:
            return [_failed(slot, e) for slot in slots]
    results = []
    for slot in slots:
        try:
            if dry_run:
                results.append(_check_open(session, slot, days))
            else:
                results.append(_reserve(session, slot, profile))
        except GranpaError as e:
            results.append(_failed(slot, e))
    return results


def bookings(session, now=None):
    now = datetime.now(UTC) if now is None else now
    q = urllib.parse.urlencode(
        {
            "select": "id,start_at",
            "booked_by_user_id": "eq." + session["user"]["id"],
            "status": "eq.booked",
            "start_at": "gte." + now.astimezone(UTC).isoformat(),
            "order": "start_at.asc",
        }
    )
    path = f"/rest/v1/reservations?{q}"
    rows = _api(
        "bookings", "GET", path, None, session["access_token"]
    )
    return [
        (datetime.fromisoformat(r["start_at"]), r["id"])
        for r in rows or []
    ]


def _cancel(session, slot, reservation):
    body = {"p_reservation_id": reservation}
    path = "/rest/v1/rpc/cancel_reservation"
    _api("cancel", "POST", path, body, session["access_token"])
    return {"slot": slot, "ok": True}


def cancel(session, slots):
    slots = list(dict.fromkeys(slots))
    try:
        booked = dict(bookings(session))
    except GranpaError as e:
        return [_failed(slot, e) for slot in slots]
    results = []
    for slot in slots:
        if slot not in booked:
            results.append(_failed(slot, "no booking"))
            continue
        try:
            results.append(_cancel(session, slot, booked[slot]))
        except GranpaError as e:
            results.append(_failed(slot, e))
    return results


def format_when(slot):
    return f"{slot.astimezone(BOGOTA):%Y-%m-%d %H:%M}"


def format_result(r, dry_run=False, done="booked"):
    when = format_when(r["slot"])
    if not r["ok"]:
        return f"{when}  FAILED: {r['error']}"
    if dry_run:
        return f"{when}  open ({r['left']} left)"
    return f"{when}  {done}"


def _parser():
    p = argparse.ArgumentParser(
        prog="granpa", description="Book Gran Pared climbing slots."
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    lg = sub.add_parser("login", help="sign in with Google")
    lg.add_argument("url", nargs="?", help="URL you land on")
    s = sub.add_parser("slots", help="list open slots")
    s.add_argument("days", nargs="*", metavar="DATE")
    b = sub.add_parser("book", help="book one or more slots")
    b.add_argument(
        "--dry-run", action="store_true", help="only check"
    )
    b.add_argument("slots", nargs="+", metavar="SLOT")
    sub.add_parser("bookings", help="list your upcoming bookings")
    c = sub.add_parser("cancel", help="cancel one or more bookings")
    c.add_argument("slots", nargs="+", metavar="SLOT")
    return p


def _run(args):
    if args.cmd == "login":
        login(args.url)
        return 0
    t = today()
    try:
        if args.cmd == "slots":
            days = [parse_day(d, t) for d in args.days]
            wanted = days or [t.isoformat()]
        elif args.cmd in ("book", "cancel"):
            wanted = [parse_slot(x, t) for x in args.slots]
    except GranpaError as e:
        print(f"granpa: {e}", file=sys.stderr)
        return 2
    session = current_session()
    if args.cmd == "slots":
        for day in wanted:
            rows = get_availability(session["access_token"], day)
            print(day)
            print(format_slots(rows))
        return 0
    if args.cmd == "bookings":
        for start, _ in bookings(session):
            print(format_when(start))
        return 0
    if args.cmd == "cancel":
        results = cancel(session, wanted)
        for r in results:
            print(format_result(r, done="cancelled"))
        return 0 if all(r["ok"] for r in results) else 1
    results = book(session, wanted, dry_run=args.dry_run)
    for r in results:
        print(format_result(r, args.dry_run))
    return 0 if all(r["ok"] for r in results) else 1


def main(argv=None):
    try:
        args = _parser().parse_args(argv)
    except SystemExit as e:
        return e.code
    try:
        return _run(args)
    except GranpaError as e:
        print(f"granpa: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
