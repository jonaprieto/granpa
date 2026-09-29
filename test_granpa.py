"""Tests for granpa. Run: python3 -m unittest -v"""

import http.client
import io
import os
import stat
import tempfile
import unittest
import urllib.error
from datetime import date
from unittest import mock
from urllib.parse import parse_qs, urlparse

import granpa

TODAY = date(2026, 9, 29)
NOW = 1_790_000_000


def row(local, avail=5):
    """One get_availability row, shaped like the real RPC output."""
    start = granpa.parse_slot(local, TODAY)
    return {
        "slot_start": start.astimezone(granpa.UTC).isoformat(),
        "slot_start_local": start.strftime("%Y-%m-%dT%H:%M:%S"),
        "capacity": 8,
        "booked_count": 8 - avail,
        "available_count": avail,
        "is_available": avail > 0,
    }


class FakeHTTP:
    """Replaces granpa.request; records calls, returns queued (status, body)."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, headers=None, body=None):
        self.calls.append(
            {"method": method, "url": url, "headers": headers or {}, "body": body}
        )
        resp = self.responses.pop(0)
        return resp(method, url, body) if callable(resp) else resp


def session(expires_at=NOW + 3600):
    return {
        "access_token": "acc",
        "refresh_token": "ref",
        "expires_at": expires_at,
        "user": {"id": "user-1", "email": "me@example.com"},
    }


class TestPKCE(unittest.TestCase):
    def test_challenge_matches_rfc7636_vector(self):
        self.assertEqual(
            granpa.pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )

    def test_verifier_is_valid_and_random(self):
        a, b = granpa.pkce_verifier(), granpa.pkce_verifier()
        self.assertNotEqual(a, b)
        self.assertTrue(43 <= len(a) <= 128)
        self.assertRegex(a, r"^[A-Za-z0-9._~-]+$")


class TestAuthorizeURL(unittest.TestCase):
    def test_google_pkce_params(self):
        u = urlparse(granpa.authorize_url("http://localhost:5555/callback", "CHAL"))
        q = parse_qs(u.query)
        self.assertEqual(
            f"{u.scheme}://{u.netloc}{u.path}",
            granpa.SUPABASE_URL + "/auth/v1/authorize",
        )
        self.assertEqual(q["provider"], ["google"])
        self.assertEqual(q["redirect_to"], ["http://localhost:5555/callback"])
        self.assertEqual(q["code_challenge"], ["CHAL"])
        self.assertEqual(q["code_challenge_method"], ["s256"])


class TestExtractCode(unittest.TestCase):
    def test_from_local_callback(self):
        self.assertEqual(granpa.extract_code("/callback?code=abc123"), "abc123")

    def test_from_pasted_site_url(self):
        self.assertEqual(
            granpa.extract_code("https://app.granpared.com/users?code=xyz&foo=1"), "xyz"
        )

    def test_pasted_url_with_whitespace(self):
        self.assertEqual(
            granpa.extract_code("  https://app.granpared.com/?code=xyz\n"), "xyz"
        )

    def test_oauth_error_raises_with_description(self):
        with self.assertRaisesRegex(granpa.GranpaError, "access denied by user"):
            granpa.extract_code(
                "/callback?error=access_denied&error_description=access+denied+by+user"
            )

    def test_missing_code_raises(self):
        with self.assertRaises(granpa.GranpaError):
            granpa.extract_code("/callback?state=1")


class TestTokens(unittest.TestCase):
    def test_exchange_code_posts_pkce_grant(self):
        http = FakeHTTP(
            (
                200,
                {
                    "access_token": "a",
                    "refresh_token": "r",
                    "expires_in": 3600,
                    "user": {"id": "u"},
                },
            )
        )
        with (
            mock.patch.object(granpa, "request", http),
            mock.patch.object(granpa.time, "time", return_value=NOW),
        ):
            s = granpa.exchange_code("CODE", "VERIFIER")
        call = http.calls[0]
        self.assertEqual(call["method"], "POST")
        self.assertEqual(
            call["url"], granpa.SUPABASE_URL + "/auth/v1/token?grant_type=pkce"
        )
        self.assertEqual(call["headers"]["apikey"], granpa.SUPABASE_KEY)
        self.assertEqual(
            call["body"], {"auth_code": "CODE", "code_verifier": "VERIFIER"}
        )
        self.assertEqual(s["access_token"], "a")
        self.assertEqual(s["expires_at"], NOW + 3600)

    def test_exchange_code_failure_raises(self):
        http = FakeHTTP((400, {"error_description": "invalid flow state"}))
        with mock.patch.object(granpa, "request", http):
            with self.assertRaisesRegex(granpa.GranpaError, "invalid flow state"):
                granpa.exchange_code("CODE", "VERIFIER")

    def test_needs_refresh_uses_60s_margin(self):
        self.assertFalse(granpa.needs_refresh(session(NOW + 61), NOW))
        self.assertTrue(granpa.needs_refresh(session(NOW + 60), NOW))
        self.assertTrue(granpa.needs_refresh(session(NOW - 10), NOW))


class TestSessionStore(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "sub", "session.json")

    def tearDown(self):
        self.dir.cleanup()

    def test_roundtrip_and_private_permissions(self):
        granpa.save_session(session(), self.path)
        self.assertEqual(granpa.load_session(self.path), session())
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_load_missing_returns_none(self):
        self.assertIsNone(granpa.load_session(self.path))

    def test_valid_token_not_refreshed(self):
        granpa.save_session(session(), self.path)
        http = FakeHTTP()
        with mock.patch.object(granpa, "request", http):
            self.assertEqual(
                granpa.access_token(self.path, now=NOW)["access_token"], "acc"
            )
        self.assertEqual(http.calls, [])

    def test_expired_token_refreshed_and_saved(self):
        granpa.save_session(session(NOW - 1), self.path)
        http = FakeHTTP(
            (
                200,
                {
                    "access_token": "new",
                    "refresh_token": "ref2",
                    "expires_in": 3600,
                    "user": {"id": "user-1"},
                },
            )
        )
        with (
            mock.patch.object(granpa, "request", http),
            mock.patch.object(granpa.time, "time", return_value=NOW),
        ):
            s = granpa.access_token(self.path, now=NOW)
        self.assertEqual(
            http.calls[0]["url"],
            granpa.SUPABASE_URL + "/auth/v1/token?grant_type=refresh_token",
        )
        self.assertEqual(http.calls[0]["body"], {"refresh_token": "ref"})
        self.assertEqual(s["access_token"], "new")
        self.assertEqual(granpa.load_session(self.path)["refresh_token"], "ref2")

    def test_no_session_tells_user_to_login(self):
        with self.assertRaisesRegex(granpa.GranpaError, "granpa login"):
            granpa.access_token(self.path, now=NOW)

    def test_failed_refresh_tells_user_to_login(self):
        granpa.save_session(session(NOW - 1), self.path)
        http = FakeHTTP((400, {"error_description": "Invalid Refresh Token"}))
        with mock.patch.object(granpa, "request", http):
            with self.assertRaisesRegex(granpa.GranpaError, "granpa login"):
                granpa.access_token(self.path, now=NOW)


class TestParseSlot(unittest.TestCase):
    def check(self, spec, expected):
        self.assertEqual(granpa.parse_slot(spec, TODAY).isoformat(), expected)

    def test_hour_only(self):
        self.check("10-01@18", "2026-10-01T18:00:00-05:00")

    def test_hour_and_minute(self):
        self.check("10-01@18:20", "2026-10-01T18:20:00-05:00")

    def test_full_iso_local(self):
        self.check("2026-10-01T06:40", "2026-10-01T06:40:00-05:00")

    def test_today_is_allowed(self):
        self.check("09-29@19", "2026-09-29T19:00:00-05:00")

    def test_month_day_before_today_rolls_to_next_year(self):
        self.check("01-05@18", "2027-01-05T18:00:00-05:00")

    def test_rejects_bad_input(self):
        for bad in [
            "10-01@25",
            "10-01@18:15",
            "13-01@18",
            "02-30@18",
            "tomorrow",
            "10-01",
            "",
            "2026-01-05T18:00",
        ]:
            with self.subTest(bad=bad), self.assertRaises(granpa.GranpaError):
                granpa.parse_slot(bad, TODAY)


class TestAvailability(unittest.TestCase):
    def test_rpc_request_shape(self):
        http = FakeHTTP((200, [row("10-01@18")]))
        with mock.patch.object(granpa, "request", http):
            rows = granpa.get_availability("TOKEN", "2026-10-01")
        call = http.calls[0]
        self.assertEqual(
            call["url"], granpa.SUPABASE_URL + "/rest/v1/rpc/get_availability"
        )
        self.assertEqual(call["headers"]["apikey"], granpa.SUPABASE_KEY)
        self.assertEqual(call["headers"]["Authorization"], "Bearer TOKEN")
        self.assertEqual(call["body"], {"p_date": "2026-10-01"})
        self.assertEqual(len(rows), 1)

    def test_format_lists_only_open_slots(self):
        text = granpa.format_slots(
            [row("10-01@06", 0), row("10-01@06:20", 5), row("10-01@18:40", 1)]
        )
        self.assertNotIn("06:00", text)
        self.assertIn("06:20", text)
        self.assertIn("5 left", text)
        self.assertIn("18:40", text)
        self.assertIn("1 left", text)

    def test_format_empty_day(self):
        self.assertIn("no open slots", granpa.format_slots([row("10-01@06", 0)]))


class TestBook(unittest.TestCase):
    def slots(self, *specs):
        return [granpa.parse_slot(s, TODAY) for s in specs]

    PROFILE = (200, [{"id": "profile-9"}])
    BOOK_URL = granpa.SUPABASE_URL + "/rest/v1/rpc/create_reservations_batch"

    def test_looks_up_profile_id_once(self):
        http = FakeHTTP(self.PROFILE, (200, [{"id": "r1"}]), (200, [{"id": "r2"}]))
        with mock.patch.object(granpa, "request", http):
            granpa.book(session(), self.slots("10-01@18", "10-02@18"))
        lookup = http.calls[0]
        self.assertEqual(lookup["method"], "GET")
        self.assertEqual(
            lookup["url"],
            granpa.SUPABASE_URL + "/rest/v1/profiles?select=id&auth_user_id=eq.user-1",
        )
        self.assertEqual(lookup["headers"]["Authorization"], "Bearer acc")
        self.assertEqual([c["url"] for c in http.calls[1:]], [self.BOOK_URL] * 2)

    def test_missing_profile_fails_every_slot_without_booking(self):
        http = FakeHTTP((200, []))
        with mock.patch.object(granpa, "request", http):
            results = granpa.book(session(), self.slots("10-01@18", "10-02@18"))
        self.assertEqual(len(http.calls), 1)
        self.assertEqual([r["ok"] for r in results], [False, False])
        self.assertIn("profile", results[0]["error"])

    def test_one_rpc_per_slot_with_params(self):
        http = FakeHTTP(self.PROFILE, (200, [{"id": "r1"}]), (200, [{"id": "r2"}]))
        with mock.patch.object(granpa, "request", http):
            results = granpa.book(session(), self.slots("10-01@18", "10-03@19:20"))
        first, second = http.calls[1], http.calls[2]
        self.assertEqual(first["url"], self.BOOK_URL)
        self.assertEqual(first["headers"]["Authorization"], "Bearer acc")
        self.assertEqual(first["body"]["p_start_at"], "2026-10-01T23:00:00+00:00")
        self.assertEqual(first["body"]["p_participant_profile_id"], "profile-9")
        self.assertEqual(first["body"]["p_dependent_ids"], [])
        self.assertEqual(second["body"]["p_start_at"], "2026-10-04T00:20:00+00:00")
        self.assertTrue(all(r["ok"] for r in results))

    def test_duplicate_slots_booked_once(self):
        http = FakeHTTP(self.PROFILE, (200, [{"id": "r1"}]))
        with mock.patch.object(granpa, "request", http):
            results = granpa.book(
                session(), self.slots("10-01@18", "2026-10-01T18:00", "10-01@18:00")
            )
        self.assertEqual(len(http.calls), 2)
        self.assertEqual(len(results), 1)

    def test_failure_does_not_stop_remaining_slots(self):
        http = FakeHTTP(
            self.PROFILE, (400, {"message": "Slot is full"}), (200, [{"id": "r2"}])
        )
        with mock.patch.object(granpa, "request", http):
            results = granpa.book(session(), self.slots("10-01@18", "10-02@18"))
        self.assertEqual(len(http.calls), 3)
        self.assertEqual([r["ok"] for r in results], [False, True])
        self.assertIn("Slot is full", results[0]["error"])

    def test_network_error_on_one_slot_does_not_stop_the_rest(self):
        def boom(m, u, b):
            raise granpa.GranpaError("network error: connection reset")

        http = FakeHTTP(self.PROFILE, boom, (200, [{"id": "r2"}]))
        with mock.patch.object(granpa, "request", http):
            results = granpa.book(session(), self.slots("10-01@18", "10-02@18"))
        self.assertEqual([r["ok"] for r in results], [False, True])
        self.assertIn("connection reset", results[0]["error"])

    def test_dry_run_checks_availability_without_booking(self):
        days = {"2026-10-01": [row("10-01@18", 3)], "2026-10-02": [row("10-02@18", 0)]}
        http = FakeHTTP(*[lambda m, u, b: (200, days[b["p_date"]])] * 2)
        with mock.patch.object(granpa, "request", http):
            results = granpa.book(
                session(), self.slots("10-01@18", "10-02@18"), dry_run=True
            )
        self.assertTrue(all("get_availability" in c["url"] for c in http.calls))
        self.assertEqual([r["ok"] for r in results], [True, False])

    def test_dry_run_fetches_each_day_once(self):
        http = FakeHTTP(lambda m, u, b: (200, [row("10-01@18"), row("10-01@19")]))
        with mock.patch.object(granpa, "request", http):
            granpa.book(session(), self.slots("10-01@18", "10-01@19"), dry_run=True)
        self.assertEqual(len(http.calls), 1)

    def test_dry_run_unknown_slot_is_not_ok(self):
        http = FakeHTTP((200, [row("10-01@18")]))
        with mock.patch.object(granpa, "request", http):
            results = granpa.book(session(), self.slots("10-01@23"), dry_run=True)
        self.assertFalse(results[0]["ok"])


class TestRequest(unittest.TestCase):
    def urlopen_raising(self, exc):
        return mock.patch.object(granpa.urllib.request, "urlopen", side_effect=exc)

    def http_error(self, status, body):
        return urllib.error.HTTPError("https://x", status, "err", {}, io.BytesIO(body))

    def test_json_error_body_returned_with_status(self):
        with self.urlopen_raising(self.http_error(400, b'{"message": "Slot is full"}')):
            self.assertEqual(
                granpa.request("POST", "https://x", {}, {}),
                (400, {"message": "Slot is full"}),
            )

    def test_non_json_error_body_becomes_message(self):
        with self.urlopen_raising(self.http_error(502, b"<html>Bad Gateway</html>")):
            status, data = granpa.request("POST", "https://x", {}, {})
        self.assertEqual(status, 502)
        self.assertIn("Bad Gateway", data["message"])

    def test_network_error_raises_readable(self):
        with self.urlopen_raising(
            urllib.error.URLError("nodename nor servname provided")
        ):
            with self.assertRaisesRegex(granpa.GranpaError, "network"):
                granpa.request("GET", "https://x")

    def test_truncated_body_raises_readable(self):
        resp = mock.MagicMock()
        resp.__enter__.return_value.read.side_effect = http.client.IncompleteRead(b"")
        with mock.patch.object(granpa.urllib.request, "urlopen", return_value=resp):
            with self.assertRaisesRegex(granpa.GranpaError, "network"):
                granpa.request("POST", "https://x", {}, {})

    def test_socket_errors_raise_readable(self):
        for exc in (ConnectionResetError("reset by peer"), TimeoutError("timed out")):
            with self.subTest(exc=exc), self.urlopen_raising(exc):
                with self.assertRaisesRegex(granpa.GranpaError, "network"):
                    granpa.request("GET", "https://x")

    def test_rpc_error_status_raises_readable(self):
        http = FakeHTTP((502, {"message": "Bad Gateway"}))
        with mock.patch.object(granpa, "request", http):
            with self.assertRaisesRegex(granpa.GranpaError, "502.*Bad Gateway"):
                granpa.get_availability("TOKEN", "2026-10-01")


class TestSlotsCommand(unittest.TestCase):
    def run_slots(self, argv, rows_by_day):
        calls = []

        def fake(token, day):
            calls.append((token, day))
            return rows_by_day[day]

        out = io.StringIO()
        with (
            mock.patch.object(granpa, "access_token", return_value=session()),
            mock.patch.object(granpa, "get_availability", side_effect=fake),
            mock.patch.object(granpa, "today", return_value=TODAY),
            mock.patch("sys.stdout", out),
            mock.patch("sys.stderr", io.StringIO()),
        ):
            code = granpa.main(argv)
        return code, calls, out.getvalue()

    def test_prints_open_slots_per_day(self):
        days = {
            "2026-10-01": [row("10-01@18", 2), row("10-01@19", 0)],
            "2027-01-05": [row("01-05@07", 8)],
        }
        code, calls, out = self.run_slots(["slots", "10-01", "2027-01-05"], days)
        self.assertEqual(code, 0)
        self.assertEqual(calls, [("acc", "2026-10-01"), ("acc", "2027-01-05")])
        self.assertIn("2026-10-01", out)
        self.assertIn("18:00", out)
        self.assertNotIn("19:00", out)
        self.assertIn("07:00", out)

    def test_defaults_to_today(self):
        _, calls, _ = self.run_slots(["slots"], {"2026-09-29": []})
        self.assertEqual(calls, [("acc", "2026-09-29")])

    def test_bad_date_exits_2_without_fetching(self):
        code, calls, _ = self.run_slots(["slots", "10-01", "nope"], {})
        self.assertEqual(code, 2)
        self.assertEqual(calls, [])

    def test_server_error_exits_1_without_traceback(self):
        err = io.StringIO()
        with (
            mock.patch.object(granpa, "access_token", return_value=session()),
            mock.patch.object(
                granpa,
                "get_availability",
                side_effect=granpa.GranpaError("server said 502"),
            ),
            mock.patch.object(granpa, "today", return_value=TODAY),
            mock.patch("sys.stdout", io.StringIO()),
            mock.patch("sys.stderr", err),
        ):
            code = granpa.main(["slots", "10-01"])
        self.assertEqual(code, 1)
        self.assertIn("502", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())


class TestMain(unittest.TestCase):
    def run_main(self, argv, results=None):
        out = io.StringIO()
        with (
            mock.patch.object(granpa, "access_token", return_value=session()),
            mock.patch.object(granpa, "book", return_value=results or []) as book,
            mock.patch.object(granpa, "today", return_value=TODAY),
            mock.patch("sys.stdout", out),
            mock.patch("sys.stderr", io.StringIO()),
        ):
            return granpa.main(argv), book, out.getvalue()

    def result(self, spec, ok, error=None):
        r = {"slot": granpa.parse_slot(spec, TODAY), "ok": ok}
        if error:
            r["error"] = error
        return r

    def test_book_exit_zero_when_all_ok(self):
        code, book, _ = self.run_main(
            ["book", "10-01@18", "10-02@18"],
            [self.result("10-01@18", True), self.result("10-02@18", True)],
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(book.call_args.args[1]), 2)

    def test_book_exit_nonzero_when_any_fails(self):
        code, _, _ = self.run_main(
            ["book", "10-01@18", "10-02@18"],
            [self.result("10-01@18", True), self.result("10-02@18", False, "full")],
        )
        self.assertEqual(code, 1)

    def test_book_prints_one_line_per_slot(self):
        _, _, out = self.run_main(
            ["book", "10-01@18", "10-02@18:20"],
            [
                self.result("10-01@18", True),
                self.result("10-02@18:20", False, "Slot is full"),
            ],
        )
        lines = [l for l in out.splitlines() if l.strip()]
        self.assertEqual(len(lines), 2)
        self.assertIn("2026-10-01 18:00", lines[0])
        self.assertIn("booked", lines[0])
        self.assertIn("2026-10-02 18:20", lines[1])
        self.assertIn("Slot is full", lines[1])

    def test_bad_slot_rejected_before_any_booking(self):
        code, book, _ = self.run_main(["book", "10-01@18", "nonsense"])
        self.assertEqual(code, 2)
        book.assert_not_called()

    def test_no_slots_is_usage_error(self):
        with mock.patch("sys.stderr", io.StringIO()):
            code, book, _ = self.run_main(["book"])
        self.assertEqual(code, 2)
        book.assert_not_called()

    def test_dry_run_flag_passed(self):
        _, book, _ = self.run_main(
            ["book", "--dry-run", "10-01@18"], [self.result("10-01@18", True)]
        )
        self.assertTrue(book.call_args.kwargs["dry_run"])

    def test_not_logged_in_exits_with_message(self):
        err = io.StringIO()
        with (
            mock.patch.object(
                granpa,
                "access_token",
                side_effect=granpa.GranpaError("run `granpa login` first"),
            ),
            mock.patch("sys.stdout", io.StringIO()),
            mock.patch("sys.stderr", err),
        ):
            code = granpa.main(["book", "10-01@18"])
        self.assertEqual(code, 1)
        self.assertIn("granpa login", err.getvalue())

    def test_default_session_path(self):
        self.assertEqual(
            granpa.SESSION_PATH, os.path.expanduser("~/.config/granpa/session.json")
        )


class TestLogin(unittest.TestCase):
    """Two-step login: Supabase only redirects to the site, so the user pastes that URL back."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.pending = os.path.join(self.dir.name, "sub", "pending")
        patcher = mock.patch.object(granpa, "PENDING_PATH", self.pending)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.dir.cleanup)

    def run_login(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(granpa.webbrowser, "open") as browser,
            mock.patch.object(
                granpa, "exchange_code", return_value=session()
            ) as exchange,
            mock.patch.object(granpa, "save_session") as save,
            mock.patch("sys.stdout", out),
            mock.patch("sys.stderr", err),
        ):
            code = granpa.main(["login", *args])
        return code, browser, exchange, save, out.getvalue(), err.getvalue()

    def test_start_saves_verifier_and_opens_browser(self):
        code, browser, exchange, _, out, _ = self.run_login()
        self.assertEqual(code, 0)
        with open(self.pending) as f:
            verifier = f.read().strip()
        self.assertEqual(stat.S_IMODE(os.stat(self.pending).st_mode), 0o600)
        url = browser.call_args.args[0]
        self.assertIn(url, out)
        self.assertEqual(
            parse_qs(urlparse(url).query)["code_challenge"],
            [granpa.pkce_challenge(verifier)],
        )
        self.assertIn("granpa login '", out)
        exchange.assert_not_called()

    def test_start_twice_uses_a_fresh_verifier(self):
        self.run_login()
        with open(self.pending) as f:
            first = f.read()
        self.run_login()
        with open(self.pending) as f:
            self.assertNotEqual(f.read(), first)

    def test_finish_exchanges_with_saved_verifier(self):
        self.run_login()
        with open(self.pending) as f:
            verifier = f.read().strip()
        code, browser, exchange, save, out, _ = self.run_login(
            "https://app.granpared.com/users?code=C"
        )
        self.assertEqual(code, 0)
        exchange.assert_called_once_with("C", verifier)
        save.assert_called_once_with(session(), granpa.SESSION_PATH)
        browser.assert_not_called()
        self.assertFalse(os.path.exists(self.pending))
        self.assertIn("me@example.com", out)

    def test_finish_without_start_asks_to_start(self):
        code, _, exchange, save, _, err = self.run_login(
            "https://app.granpared.com/users?code=C"
        )
        self.assertEqual(code, 1)
        self.assertIn("granpa login", err)
        exchange.assert_not_called()
        save.assert_not_called()

    def test_finish_with_oauth_error_exits_1_without_saving(self):
        self.run_login()
        code, _, exchange, save, _, err = self.run_login(
            "https://app.granpared.com/users?error=access_denied&error_description=nope"
        )
        self.assertEqual(code, 1)
        self.assertIn("nope", err)
        exchange.assert_not_called()
        save.assert_not_called()


if __name__ == "__main__":
    unittest.main()
