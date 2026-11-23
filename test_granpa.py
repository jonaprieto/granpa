import contextlib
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
BASE = granpa.SUPABASE_URL
AVAIL_URL = BASE + "/rest/v1/rpc/get_availability"
BOOK_URL = BASE + "/rest/v1/rpc/create_reservations_batch"
CANCEL_URL = BASE + "/rest/v1/rpc/cancel_reservation"
PROFILE = (200, [{"id": "profile-9"}])


def slot(spec):
    return granpa.parse_slot(spec, TODAY)


def row(spec, left=5):
    start = slot(spec)
    return {
        "slot_start": start.astimezone(granpa.UTC).isoformat(),
        "slot_start_local": f"{start:%Y-%m-%dT%H:%M:%S}",
        "available_count": left,
        "is_available": left > 0,
    }


def booked(spec, rid):
    return {
        "id": rid,
        "start_at": slot(spec).astimezone(granpa.UTC).isoformat(),
    }


def session(expires_at=NOW + 3600):
    return {
        "access_token": "acc",
        "refresh_token": "ref",
        "expires_at": expires_at,
        "user": {"id": "user-1", "email": "me@example.com"},
    }


def token_reply(access="a", refresh="r"):
    return 200, {
        "access_token": access,
        "refresh_token": refresh,
        "expires_in": 3600,
        "user": {"id": "user-1"},
    }


class FakeHTTP:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, method, url, headers=None, body=None):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": headers or {},
                "body": body,
            }
        )
        reply = self.replies.pop(0)
        return reply(body) if callable(reply) else reply

    @property
    def urls(self):
        return [c["url"] for c in self.calls]


def fake(*replies):
    http = FakeHTTP(*replies)
    return http, mock.patch.object(granpa, "request", http)


def raising(exc):
    def reply(body):
        raise exc

    return reply


def run_cli(argv, **patches):
    out, err = io.StringIO(), io.StringIO()
    today = mock.Mock(return_value=TODAY)
    with (
        mock.patch.multiple(granpa, today=today, **patches),
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(err),
    ):
        code = granpa.main(argv)
    return code, out.getvalue(), err.getvalue()


def urlopen(**kw):
    return mock.patch.object(granpa.urllib.request, "urlopen", **kw)


def http_reply(status, raw):
    r = mock.MagicMock()
    r.__enter__.return_value.status = status
    r.__enter__.return_value.read.return_value = raw
    return r


def http_error(status, raw):
    return urllib.error.HTTPError(
        "https://x", status, "err", {}, io.BytesIO(raw)
    )


class TestPKCE(unittest.TestCase):
    def test_challenge_matches_rfc7636_vector(self):
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        self.assertEqual(
            granpa.pkce_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )

    def test_verifier_is_valid_and_random(self):
        a, b = granpa.pkce_verifier(), granpa.pkce_verifier()
        self.assertNotEqual(a, b)
        self.assertTrue(43 <= len(a) <= 128)
        self.assertRegex(a, r"^[A-Za-z0-9._~-]+$")


class TestAuthorizeURL(unittest.TestCase):
    def test_google_pkce_params(self):
        url = granpa.authorize_url("https://site/cb", "CHAL")
        u = urlparse(url)
        self.assertEqual(
            f"{u.scheme}://{u.netloc}{u.path}",
            BASE + "/auth/v1/authorize",
        )
        self.assertEqual(
            parse_qs(u.query),
            {
                "provider": ["google"],
                "redirect_to": ["https://site/cb"],
                "code_challenge": ["CHAL"],
                "code_challenge_method": ["s256"],
            },
        )


class TestExtractCode(unittest.TestCase):
    def test_accepted_inputs(self):
        cases = {
            "/callback?code=abc123": "abc123",
            "https://app.granpared.com/users?code=xyz&a=1": "xyz",
            "  https://app.granpared.com/?code=xyz\n": "xyz",
            " 28756b7a-c048-4cac-a1c6 \n": "28756b7a-c048-4cac-a1c6",
        }
        for text, code in cases.items():
            with self.subTest(text=text):
                self.assertEqual(granpa.extract_code(text), code)

    def test_oauth_error_raises_with_description(self):
        url = (
            "/cb?error=access_denied&error_description=denied+by+user"
        )
        with self.assertRaisesRegex(
            granpa.GranpaError, "denied by user"
        ):
            granpa.extract_code(url)

    def test_missing_code_raises(self):
        with self.assertRaises(granpa.GranpaError):
            granpa.extract_code("/callback?state=1")


class TestRequest(unittest.TestCase):
    def test_success_sends_json_and_parses_reply(self):
        reply = http_reply(200, b'[{"a": 1}]')
        with urlopen(return_value=reply) as op:
            got = granpa.request(
                "POST", "https://x/y", {"apikey": "K"}, {"p": 1}
            )
        self.assertEqual(got, (200, [{"a": 1}]))
        req = op.call_args.args[0]
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(req.full_url, "https://x/y")
        self.assertEqual(req.data, b'{"p": 1}')
        self.assertEqual(req.get_header("Apikey"), "K")
        self.assertEqual(
            req.get_header("Content-type"), "application/json"
        )

    def test_empty_reply_is_none(self):
        with urlopen(return_value=http_reply(204, b"")):
            got = granpa.request("GET", "https://x")
        self.assertEqual(got, (204, None))

    def test_json_error_body_returned_with_status(self):
        err = http_error(400, b'{"message": "Slot is full"}')
        with urlopen(side_effect=err):
            got = granpa.request("POST", "https://x", {}, {})
        self.assertEqual(got, (400, {"message": "Slot is full"}))

    def test_non_json_error_body_becomes_message(self):
        err = http_error(502, b"<html>Bad Gateway</html>")
        with urlopen(side_effect=err):
            status, data = granpa.request("POST", "https://x", {}, {})
        self.assertEqual(status, 502)
        self.assertIn("Bad Gateway", data["message"])

    def test_transport_failures_raise_readable(self):
        truncated = http_reply(200, b"")
        truncated.__enter__.return_value.read.side_effect = (
            http.client.IncompleteRead(b"")
        )
        cases = [
            {"side_effect": urllib.error.URLError("no dns")},
            {"side_effect": ConnectionResetError("reset")},
            {"side_effect": TimeoutError("timed out")},
            {"return_value": truncated},
        ]
        for kw in cases:
            with (
                self.subTest(kw=kw),
                urlopen(**kw),
                self.assertRaisesRegex(granpa.GranpaError, "network"),
            ):
                granpa.request("GET", "https://x")


class TestTokens(unittest.TestCase):
    def test_exchange_code_posts_pkce_grant(self):
        http, patch = fake(token_reply())
        clock = mock.patch.object(
            granpa.time, "time", return_value=NOW
        )
        with patch, clock:
            s = granpa.exchange_code("CODE", "VERIFIER")
        (call,) = http.calls
        self.assertEqual(call["method"], "POST")
        self.assertEqual(
            call["url"], BASE + "/auth/v1/token?grant_type=pkce"
        )
        self.assertEqual(
            call["headers"]["apikey"], granpa.SUPABASE_KEY
        )
        self.assertEqual(
            call["body"],
            {"auth_code": "CODE", "code_verifier": "VERIFIER"},
        )
        self.assertEqual(s["access_token"], "a")
        self.assertEqual(s["expires_at"], NOW + 3600)

    def test_exchange_code_failure_raises(self):
        _, patch = fake((400, {"error_description": "invalid flow"}))
        with (
            patch,
            self.assertRaisesRegex(
                granpa.GranpaError, "invalid flow"
            ),
        ):
            granpa.exchange_code("CODE", "VERIFIER")

    def test_needs_refresh_uses_60s_margin(self):
        self.assertFalse(granpa.needs_refresh(session(NOW + 61), NOW))
        self.assertTrue(granpa.needs_refresh(session(NOW + 60), NOW))
        self.assertTrue(granpa.needs_refresh(session(NOW - 10), NOW))


class TestSessionStore(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "sub", "session.json")

    def current(self, *replies):
        http, patch = fake(*replies)
        clock = mock.patch.object(
            granpa.time, "time", return_value=NOW
        )
        with patch, clock:
            return granpa.current_session(self.path, now=NOW), http

    def test_roundtrip_and_private_permissions(self):
        granpa.save_session(session(), self.path)
        self.assertEqual(granpa.load_session(self.path), session())
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        self.assertEqual(mode, 0o600)

    def test_load_missing_returns_none(self):
        self.assertIsNone(granpa.load_session(self.path))

    def test_default_paths(self):
        config = os.path.expanduser("~/.config/granpa")
        self.assertEqual(
            granpa.SESSION_PATH, os.path.join(config, "session.json")
        )
        self.assertEqual(
            granpa.PENDING_PATH, os.path.join(config, "pending")
        )

    def test_valid_token_not_refreshed(self):
        granpa.save_session(session(), self.path)
        s, http = self.current()
        self.assertEqual(s["access_token"], "acc")
        self.assertEqual(http.calls, [])

    def test_expired_token_refreshed_and_saved(self):
        granpa.save_session(session(NOW - 1), self.path)
        s, http = self.current(token_reply("new", "ref2"))
        (call,) = http.calls
        self.assertEqual(
            call["url"],
            BASE + "/auth/v1/token?grant_type=refresh_token",
        )
        self.assertEqual(call["body"], {"refresh_token": "ref"})
        self.assertEqual(s["access_token"], "new")
        saved = granpa.load_session(self.path)
        self.assertEqual(saved["refresh_token"], "ref2")

    def test_no_session_tells_user_to_login(self):
        with self.assertRaisesRegex(
            granpa.GranpaError, "granpa login"
        ):
            self.current()

    def test_failed_refresh_tells_user_to_login(self):
        granpa.save_session(session(NOW - 1), self.path)
        bad = (400, {"error_description": "Invalid Refresh Token"})
        with self.assertRaisesRegex(
            granpa.GranpaError, "granpa login"
        ):
            self.current(bad)


class TestParse(unittest.TestCase):
    def test_slot_formats(self):
        cases = {
            "10-01@18": "2026-10-01T18:00:00-05:00",
            "10-01@18:20": "2026-10-01T18:20:00-05:00",
            "10-01@7": "2026-10-01T07:00:00-05:00",
            "2026-10-01T06:40": "2026-10-01T06:40:00-05:00",
            "09-29@19": "2026-09-29T19:00:00-05:00",
            "01-05@18": "2027-01-05T18:00:00-05:00",
        }
        for spec, iso in cases.items():
            with self.subTest(spec=spec):
                self.assertEqual(slot(spec).isoformat(), iso)

    def test_slot_rejects_bad_input(self):
        bad = [
            "10-01@25",
            "10-01@18:15",
            "13-01@18",
            "02-30@18",
            "tomorrow",
            "10-01",
            "",
            "2026-01-05T18:00",
        ]
        for spec in bad:
            with (
                self.subTest(spec=spec),
                self.assertRaises(granpa.GranpaError),
            ):
                slot(spec)

    def test_day_formats(self):
        cases = {
            "10-01": "2026-10-01",
            "09-29": "2026-09-29",
            "01-05": "2027-01-05",
            "2027-02-03": "2027-02-03",
        }
        for spec, day in cases.items():
            with self.subTest(spec=spec):
                self.assertEqual(granpa.parse_day(spec, TODAY), day)

    def test_day_rejects_bad_input(self):
        for spec in ["nope", "2026-01-05", "02-30", "10-1"]:
            with (
                self.subTest(spec=spec),
                self.assertRaises(granpa.GranpaError),
            ):
                granpa.parse_day(spec, TODAY)


class TestAvailability(unittest.TestCase):
    def test_rpc_request_shape(self):
        http, patch = fake((200, [row("10-01@18")]))
        with patch:
            rows = granpa.get_availability("TOKEN", "2026-10-01")
        (call,) = http.calls
        headers = call["headers"]
        self.assertEqual(call["url"], AVAIL_URL)
        self.assertEqual(headers["apikey"], granpa.SUPABASE_KEY)
        self.assertEqual(headers["Authorization"], "Bearer TOKEN")
        self.assertEqual(call["body"], {"p_date": "2026-10-01"})
        self.assertEqual(len(rows), 1)

    def test_error_status_raises_readable(self):
        _, patch = fake((502, {"message": "Bad Gateway"}))
        with (
            patch,
            self.assertRaisesRegex(
                granpa.GranpaError, "502.*Gateway"
            ),
        ):
            granpa.get_availability("TOKEN", "2026-10-01")

    def test_format_lists_only_open_slots(self):
        rows = [
            row("10-01@06", 0),
            row("10-01@06:20"),
            row("10-01@18:40", 1),
        ]
        self.assertEqual(
            granpa.format_slots(rows),
            "  06:20  5 left\n  18:40  1 left",
        )

    def test_format_empty_day(self):
        text = granpa.format_slots([row("10-01@06", 0)])
        self.assertEqual(text, "  no open slots")

    def test_non_dict_error_body_is_shown(self):
        _, patch = fake((500, ["boom"]))
        with (
            patch,
            self.assertRaisesRegex(granpa.GranpaError, "boom"),
        ):
            granpa.get_availability("TOKEN", "2026-10-01")

    def test_today_is_bogota_date(self):
        now = granpa.datetime(2026, 9, 30, 3, 0, tzinfo=granpa.UTC)
        clock = mock.Mock(wraps=granpa.datetime)
        clock.now.side_effect = lambda tz: now.astimezone(tz)
        with mock.patch.object(granpa, "datetime", clock):
            self.assertEqual(granpa.today(), date(2026, 9, 29))


class TestBook(unittest.TestCase):
    def book(self, specs, *replies, dry_run=False):
        http, patch = fake(*replies)
        with patch:
            slots = [slot(s) for s in specs]
            got = granpa.book(session(), slots, dry_run=dry_run)
        return got, http

    def test_looks_up_profile_id_once(self):
        _, http = self.book(
            ["10-01@18", "10-02@18"], PROFILE, (200, []), (200, [])
        )
        lookup = http.calls[0]
        self.assertEqual(lookup["method"], "GET")
        self.assertEqual(
            lookup["url"],
            BASE
            + "/rest/v1/profiles?select=id&auth_user_id=eq.user-1",
        )
        auth = lookup["headers"]["Authorization"]
        self.assertEqual(auth, "Bearer acc")
        self.assertEqual(http.urls[1:], [BOOK_URL] * 2)

    def test_missing_profile_fails_every_slot(self):
        results, http = self.book(["10-01@18", "10-02@18"], (200, []))
        self.assertEqual(len(http.calls), 1)
        self.assertEqual([r["ok"] for r in results], [False, False])
        self.assertIn("profile", results[0]["error"])

    def test_one_rpc_per_slot_with_params(self):
        results, http = self.book(
            ["10-01@18", "10-03@19:20"], PROFILE, (200, []), (200, [])
        )
        first, second = http.calls[1:]
        auth = first["headers"]["Authorization"]
        self.assertEqual(auth, "Bearer acc")
        self.assertEqual(
            first["body"],
            {
                "p_start_at": "2026-10-01T23:00:00+00:00",
                "p_participant_profile_id": "profile-9",
                "p_dependent_ids": [],
            },
        )
        self.assertEqual(
            second["body"]["p_start_at"], "2026-10-04T00:20:00+00:00"
        )
        self.assertTrue(all(r["ok"] for r in results))

    def test_duplicate_slots_booked_once(self):
        results, http = self.book(
            ["10-01@18", "2026-10-01T18:00", "10-01@18:00"],
            PROFILE,
            (200, []),
        )
        self.assertEqual(http.urls[1:], [BOOK_URL])
        self.assertEqual(len(results), 1)

    def test_failed_slot_does_not_stop_the_rest(self):
        reset = raising(granpa.GranpaError("network: reset"))
        failures = [
            ((400, {"message": "Slot is full"}), "Slot is full"),
            (reset, "reset"),
        ]
        for reply, why in failures:
            with self.subTest(why=why):
                results, http = self.book(
                    ["10-01@18", "10-02@18"],
                    PROFILE,
                    reply,
                    (200, []),
                )
                self.assertEqual(len(http.calls), 3)
                oks = [r["ok"] for r in results]
                self.assertEqual(oks, [False, True])
                self.assertIn(why, results[0]["error"])

    def test_dry_run_reports_open_full_and_unknown(self):
        days = {
            "2026-10-01": [row("10-01@18", 3), row("10-01@19", 0)],
            "2026-10-02": [row("10-02@18")],
        }

        def by_day(body):
            return 200, days[body["p_date"]]

        results, http = self.book(
            ["10-01@18", "10-01@19", "10-02@18", "10-02@23"],
            by_day,
            by_day,
            dry_run=True,
        )
        self.assertEqual(http.urls, [AVAIL_URL] * 2)
        self.assertEqual(
            [
                (r["ok"], r.get("left"), r.get("error"))
                for r in results
            ],
            [
                (True, 3, None),
                (False, None, "full"),
                (True, 5, None),
                (False, None, "no such slot"),
            ],
        )


class TestBookings(unittest.TestCase):
    def test_lists_own_upcoming_bookings_oldest_first(self):
        http, patch = fake(
            (
                200,
                [booked("10-01@18", "r1"), booked("10-03@10", "r2")],
            )
        )
        now = slot("10-01@07")
        with patch:
            got = granpa.bookings(session(), now)
        self.assertEqual(
            got, [(slot("10-01@18"), "r1"), (slot("10-03@10"), "r2")]
        )
        call = http.calls[0]
        self.assertEqual(call["method"], "GET")
        url = urlparse(call["url"])
        self.assertEqual(url.path, "/rest/v1/reservations")
        self.assertEqual(
            parse_qs(url.query),
            {
                "select": ["id,start_at"],
                "booked_by_user_id": ["eq.user-1"],
                "status": ["eq.booked"],
                "start_at": ["gte.2026-10-01T12:00:00+00:00"],
                "order": ["start_at.asc"],
            },
        )


class TestCancel(unittest.TestCase):
    def cancel(self, specs, *replies):
        http, patch = fake(*replies)
        with patch:
            got = granpa.cancel(session(), [slot(s) for s in specs])
        return got, http

    def test_cancels_the_booking_at_each_slot(self):
        listed = (
            200,
            [booked("10-01@18", "r1"), booked("10-03@10", "r2")],
        )
        results, http = self.cancel(
            ["10-03@10", "10-01@18"], listed, (200, None), (200, None)
        )
        self.assertEqual(http.urls[1:], [CANCEL_URL] * 2)
        self.assertEqual(
            [c["body"] for c in http.calls[1:]],
            [{"p_reservation_id": "r2"}, {"p_reservation_id": "r1"}],
        )
        self.assertTrue(all(r["ok"] for r in results))

    def test_slot_without_booking_fails_and_cancels_nothing(self):
        results, http = self.cancel(
            ["10-02@18", "10-02@18:00"],
            (200, [booked("10-01@18", "r1")]),
        )
        self.assertEqual(len(http.calls), 1)
        self.assertEqual(
            [(r["ok"], r["error"]) for r in results],
            [(False, "no booking")],
        )

    def test_failed_cancel_does_not_stop_the_rest(self):
        listed = (
            200,
            [booked("10-01@18", "r1"), booked("10-03@10", "r2")],
        )
        results, _ = self.cancel(
            ["10-01@18", "10-03@10"],
            listed,
            (400, {"message": "Too late to cancel."}),
            (200, None),
        )
        self.assertEqual([r["ok"] for r in results], [False, True])
        self.assertIn("Too late to cancel.", results[0]["error"])

    def test_failed_listing_fails_every_slot(self):
        results, http = self.cancel(
            ["10-01@18", "10-03@10"], (500, {"message": "down"})
        )
        self.assertEqual(len(http.calls), 1)
        self.assertEqual([r["ok"] for r in results], [False, False])
        self.assertIn("down", results[0]["error"])


class TestBookingsAndCancelCommands(unittest.TestCase):
    def test_bookings_prints_bogota_times(self):
        listed = mock.Mock(
            return_value=[
                (slot("10-01@18"), "r1"),
                (slot("10-03@10"), "r2"),
            ]
        )
        code, out, _ = run_cli(
            ["bookings"],
            current_session=mock.Mock(return_value=session()),
            bookings=listed,
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, "2026-10-01 18:00\n2026-10-03 10:00\n")

    def test_cancel_reports_each_slot_and_exits_1_on_a_failure(self):
        results = [
            {"slot": slot("10-01@18"), "ok": True},
            {
                "slot": slot("10-02@18"),
                "ok": False,
                "error": "no booking",
            },
        ]
        cancel = mock.Mock(return_value=results)
        code, out, _ = run_cli(
            ["cancel", "10-01@18", "2026-10-02T18:00"],
            current_session=mock.Mock(return_value=session()),
            cancel=cancel,
        )
        self.assertEqual(code, 1)
        self.assertEqual(
            cancel.call_args.args[1],
            [slot("10-01@18"), slot("10-02@18")],
        )
        self.assertEqual(
            out,
            "2026-10-01 18:00  cancelled\n"
            "2026-10-02 18:00  FAILED: no booking\n",
        )

    def test_cancel_bad_input_exits_2_before_cancelling(self):
        cancel = mock.Mock()
        code, _, _ = run_cli(
            ["cancel", "nonsense"],
            current_session=mock.Mock(return_value=session()),
            cancel=cancel,
        )
        self.assertEqual(code, 2)
        cancel.assert_not_called()


class TestSlotsCommand(unittest.TestCase):
    def slots(self, argv, days=None, get=None):
        calls = []

        def fetch(token, day):
            calls.append((token, day))
            return days[day]

        code, out, err = run_cli(
            ["slots", *argv],
            current_session=mock.Mock(return_value=session()),
            get_availability=get or fetch,
        )
        return code, calls, out, err

    def test_prints_open_slots_per_day(self):
        days = {
            "2026-10-01": [row("10-01@18", 2), row("10-01@19", 0)],
            "2027-01-05": [row("01-05@07", 8)],
        }
        code, calls, out, _ = self.slots(
            ["10-01", "2027-01-05"], days
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            calls, [("acc", "2026-10-01"), ("acc", "2027-01-05")]
        )
        self.assertEqual(
            out,
            "2026-10-01\n  18:00  2 left\n"
            "2027-01-05\n  07:00  8 left\n",
        )

    def test_defaults_to_today(self):
        _, calls, _, _ = self.slots([], {"2026-09-29": []})
        self.assertEqual(calls, [("acc", "2026-09-29")])

    def test_bad_date_exits_2_without_fetching(self):
        code, calls, _, err = self.slots(["10-01", "nope"])
        self.assertEqual(code, 2)
        self.assertEqual(calls, [])
        self.assertIn("nope", err)

    def test_server_error_exits_1_without_traceback(self):
        boom = mock.Mock(side_effect=granpa.GranpaError("said 502"))
        code, _, _, err = self.slots(["10-01"], get=boom)
        self.assertEqual(code, 1)
        self.assertEqual(err, "granpa: said 502\n")


class TestBookCommand(unittest.TestCase):
    def run_book(self, argv, *oks, left=None):
        results = [
            {"slot": slot(s), "ok": ok, "error": "full", "left": left}
            for s, ok in oks
        ]
        book = mock.Mock(return_value=results)
        code, out, err = run_cli(
            ["book", *argv],
            current_session=mock.Mock(return_value=session()),
            book=book,
        )
        return code, book, out, err

    def test_all_booked_exits_0(self):
        code, book, out, _ = self.run_book(
            ["10-01@18", "10-02@18:20"],
            ("10-01@18", True),
            ("10-02@18:20", True),
        )
        self.assertEqual(code, 0)
        args, kwargs = book.call_args
        wanted = [slot("10-01@18"), slot("10-02@18:20")]
        self.assertEqual(args[1], wanted)
        self.assertFalse(kwargs["dry_run"])
        self.assertEqual(
            out,
            "2026-10-01 18:00  booked\n2026-10-02 18:20  booked\n",
        )

    def test_any_failure_exits_1_and_says_why(self):
        code, _, out, _ = self.run_book(
            ["10-01@18", "10-02@18"],
            ("10-01@18", True),
            ("10-02@18", False),
        )
        self.assertEqual(code, 1)
        self.assertIn("2026-10-02 18:00  FAILED: full", out)

    def test_dry_run_prints_seats_left(self):
        code, book, out, _ = self.run_book(
            ["--dry-run", "10-01@18"], ("10-01@18", True), left=3
        )
        self.assertEqual(code, 0)
        self.assertTrue(book.call_args.kwargs["dry_run"])
        self.assertEqual(out, "2026-10-01 18:00  open (3 left)\n")

    def test_bad_input_exits_2_before_booking(self):
        for argv in (["10-01@18", "nonsense"], []):
            with self.subTest(argv=argv):
                code, book, _, _ = self.run_book(argv)
                self.assertEqual(code, 2)
                book.assert_not_called()

    def test_not_logged_in_exits_1_with_hint(self):
        why = granpa.GranpaError("not logged in; run `granpa login`")
        code, _, err = run_cli(
            ["book", "10-01@18"],
            current_session=mock.Mock(side_effect=why),
        )
        self.assertEqual(code, 1)
        self.assertIn("granpa login", err)

    def test_ctrl_c_exits_130(self):
        code, _, _ = run_cli(
            ["book", "10-01@18"],
            current_session=mock.Mock(side_effect=KeyboardInterrupt),
        )
        self.assertEqual(code, 130)


class TestLogin(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pending = os.path.join(tmp.name, "sub", "pending")

    def login(self, *args):
        self.browser = mock.Mock()
        self.exchange = mock.Mock(return_value=session())
        self.save = mock.Mock()
        return run_cli(
            ["login", *args],
            PENDING_PATH=self.pending,
            webbrowser=self.browser,
            exchange_code=self.exchange,
            save_session=self.save,
        )

    def verifier(self):
        with open(self.pending) as f:
            return f.read().strip()

    def test_start_saves_verifier_and_opens_browser(self):
        code, out, _ = self.login()
        self.assertEqual(code, 0)
        mode = stat.S_IMODE(os.stat(self.pending).st_mode)
        self.assertEqual(mode, 0o600)
        url = self.browser.open.call_args.args[0]
        self.assertIn(url, out)
        self.assertEqual(
            parse_qs(urlparse(url).query)["code_challenge"],
            [granpa.pkce_challenge(self.verifier())],
        )
        self.assertIn("granpa login '", out)
        self.exchange.assert_not_called()

    def test_start_twice_uses_a_fresh_verifier(self):
        self.login()
        first = self.verifier()
        self.login()
        self.assertNotEqual(self.verifier(), first)

    def test_finish_exchanges_with_saved_verifier(self):
        self.login()
        verifier = self.verifier()
        code, out, _ = self.login("https://app.granpared.com/?code=C")
        self.assertEqual(code, 0)
        self.exchange.assert_called_once_with("C", verifier)
        self.save.assert_called_once_with(
            session(), granpa.SESSION_PATH
        )
        self.browser.open.assert_not_called()
        self.assertFalse(os.path.exists(self.pending))
        self.assertIn("me@example.com", out)

    def test_finish_without_start_asks_to_start(self):
        code, _, err = self.login("https://app.granpared.com/?code=C")
        self.assertEqual(code, 1)
        self.assertIn("granpa login", err)
        self.exchange.assert_not_called()
        self.save.assert_not_called()

    def test_finish_with_oauth_error_saves_nothing(self):
        self.login()
        url = (
            "https://app.granpared.com/?error=x&error_description=no"
        )
        code, _, err = self.login(url)
        self.assertEqual(code, 1)
        self.assertIn("sign-in failed: no", err)
        self.exchange.assert_not_called()
        self.save.assert_not_called()


if __name__ == "__main__":
    unittest.main()
