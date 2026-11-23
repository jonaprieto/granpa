---
name: granpa
description: Book and cancel climbing slots at Gran Pared (Crux, Bogota) with the `granpa` CLI. Use when the user asks to book, reserve, check availability or open slots, list or cancel their bookings, or plan climbing sessions at Gran Pared ("book me Tuesday 6pm", "what's open Thursday", "reserve 3 sessions next week", "cancel my Friday booking").
---

# granpa

`granpa` is a CLI on PATH that books Gran Pared slots through its
Supabase backend with the user's own Google login.

## Commands

```
granpa slots [DATE...]         open slots (MM-DD or YYYY-MM-DD)
granpa book --dry-run SLOT...  check slots, book nothing
granpa book SLOT...            book; one line per slot
granpa bookings                your upcoming bookings
granpa cancel SLOT...          cancel; one line per slot
granpa login [URL]             two-step Google sign-in
```

SLOT is `MM-DD@HH`, `MM-DD@HH:MM` or `YYYY-MM-DDTHH:MM` in Bogota
time (UTC-5). Slots last 20 minutes and start at :00, :20 or :40.
An `MM-DD` earlier than today means next year. Exit codes: 0 all
ok, 1 a slot failed or auth/network error, 2 bad input.

## Booking requests

1. Resolve relative dates ("Tuesday", "next week") against today
   in Bogota and state the concrete dates.
2. Run `granpa slots` first when the user gave no exact time.
3. Book directly with `granpa book ...` without asking for
   confirmation. Ask only when the day or time is ambiguous.
4. Report each line with its date and time. For failed slots say
   why; don't retry or pick substitutes without asking.
5. Dry run does not know about the user's existing bookings; run
   `granpa bookings` for those.

## Cancel requests

1. Run `granpa bookings` and pick the ones the request names.
   Its lines (`2026-12-31 19:00`) become `2026-12-31T19:00`.
2. Cancel with `granpa cancel ...` when the request names them
   clearly ("my Friday booking", "the rest of the year"); ask when
   it is ambiguous. Cancelling cannot be undone, and a cancelled
   slot may fill before it can be booked again.
3. Report each line. "no booking" means nothing was booked at that
   time.

## Errors

- "not logged in" or "run `granpa login`": run `granpa login`,
  give the user the printed Google URL, and wait for them to sign
  in and paste back the URL they land on (or just its `code`).
  Then run `granpa login '<URL or code>'` and retry. Never type
  their credentials or click through Google consent for them.
  After one login the refresh token keeps it working unattended.
- Codes expire within minutes and only match the latest step 1;
  if step 2 fails, start over.
- "network error: IncompleteRead": the Claude Code sandbox proxy
  truncates Supabase responses. Rerun outside the sandbox.
- Other network errors: report them; don't loop on retries.
- A booking error about an unknown or missing parameter means the
  backend RPC changed; see `_reserve` or `_cancel` in `granpa.py`.
