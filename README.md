# CyberNova: role-based data masking for banking (BFSI-01)

Stored data is never changed. What a person sees depends on who they are: customers see their own
bank statement in full, managers and admins see the staff console with sensitive fields masked by policy.

## Run it

    pip install -r requirements.txt
    python server.py                      # http://127.0.0.1:5000
    python -m unittest test_server test_tagging_audit test_db    # tests (run `python db.py init` once before test_db)

The first start builds `site.db` (the 10 hardcoded customers in `profiles.py`) and `auth.db` (logins).
`python site_db.py reset` rebuilds the customers. Delete `auth.db` to reset logins. All databases, and the two
key files the server creates, are git-ignored. In production set `MASKING_SECRET_KEY` and `FLASK_SECRET_KEY`.

Logins for the demo are in `DEMO_LOGINS.md` (delete that file if the repo goes public).

## Who sees what

| | Customer (`user`) | Manager | Admin |
|---|---|---|---|
| Opens | `/statement` | `/console` | `/console` |
| Own name, Aadhaar, PAN, card, balance, transactions | full | n/a | n/a |
| Other customers | never | name, balance in full; card, Aadhaar, PAN, phone last 4 | same, but phone in full |
| Audit log | no | own team | everything |
| Total debt column (outstanding loans, red) | no | no | yes |
| Freeze or unfreeze a customer's account | no | no | yes |
| Create customer logins, approve access requests | no | no | yes |

A frozen customer can still sign in, but sees only "Your account has been frozen" and no data. The check runs on every request, so an open session is cut off the moment the admin freezes it. Freezes are stored in `auth.db` and every freeze or unfreeze is audited.

A customer can request manager or admin access; the admin sees the request under *Access policies* and
approves or denies it. The role is read from the database on every request, so an approval applies at once.

## How a staff request flows

    login (accounts.py)           role comes from the server session, never from the browser
      -> leakguard.py             refuse filters / aliases / sub-queries on columns the role cannot see
      -> db.run_query()           read-only SQL with ? placeholders
      -> tagger.py                which columns are sensitive (detected once at start-up)
      -> policies.py              what the role may see per sensitivity level
      -> masking.py               SHOW / PARTIAL / HASH / REDACT row by row
      -> audit.py                 one entry per query, failures and blocked attempts included

Customers skip masking: `/api/me/statement` selects rows by the `customer_id` in their session,
and ignores any `customer_id` sent by the browser.

## Files

| File | What it is | Owner |
|---|---|---|
| `schema.sql`, `db.py`, `seed.py`, `test_db.py` | database layer, read-only connection, 1000-row random data for `bank.db` | Person 1 |
| `policies.py`, `masking.py` | role policies and masking | Person 2 (admin role and last-4 separators added) |
| `tagger.py`, `audit.py`, `test_tagging_audit.py` | auto-tagging and audit log | Person 4 |
| `server.py`, `web/`, `accounts.py`, `profiles.py`, `site_db.py`, `leakguard.py`, `test_server.py` | the website | Person 3 |
| `ground_truth_tags.json` | answer key for the tagger test | |

## Sign-up page and the look of the site

`/signup` is a public page. It asks for the whole customer record — name, email, mobile, date of birth,
address, city, PAN and Aadhaar — and every box is required. The page checks each one as you type (including
the Aadhaar check digit, the same Verhoeff test the server runs) and the server checks them all again.

Signing up **never creates a login**. Only the details and a salted hash of the password are stored in
`signup_requests`, so the 14 demo logins and the ones an admin creates are still the only ones that work.
The admin sees each request in full on the Users page and opens the account with one click: the person keeps
the password they chose, and the bank issues their login ID (`user11`, `user12`, …). Signing in is only ever
a login ID and a password; the email address is a contact detail, not a credential.
At most 200 requests can wait at once, and a second request from the same email is ignored.

Every page — sign in, sign up, the customer statement and the staff console — shares one dark theme in
`web/assets/theme.css`, with the shared chrome in `web/assets/theme.js`. The sign-in page (the home screen) and every in-app page carry `<body class="app">`, which drops the film
grain and paints one deep blue-to-black gradient (`--app-grad` over `--app-bg`). The sign-in page keeps its
WebGL CYBERNOVA animation over that gradient. The sign-up page still has its own starburst backdrop. The sign-in page keeps its WebGL
CYBERNOVA animation. Fonts are bundled in `web/assets` (Geist and Geist Mono, both OFL).

Three pieces from the React Bits library are used, rewritten in plain CSS and JavaScript because the site is
served as static files by Flask and has no React or build step:

- **Pill nav** in the top right of every page. Each item is a raised tile; hovering rises a white circle
  through it while the label rolls over, and a small dot springs across to whichever item is the page you are
  on. Logged out it reads Sign in / Sign up; a customer gets Statement and Sign out; staff get Console, their
  role and Sign out, with My statement when they also hold an account.
- **Specular button** on the CYBERNOVA mark in the top middle. A WebGL light rides the edge of the glass and
  leans toward the cursor, dimming to a single glint when the pointer is away.
- **Permission card** for access requests, on the admin's Users page. The folder art, Allow and Deny, and a
  receipt with Undo. The decision is sent five seconds after the admin chooses, so Undo really does cancel it;
  nothing reaches the server until that grace period is up.

## Email verification at sign-up

Sign-up is two steps. When the form is submitted the server validates every field, holds the
details as *unverified* in `signup_otps`, and emails a 6-digit code. The person enters the code,
and only then does the request move into the admin queue. An email that is never verified never
reaches the admin, and still no login exists until an admin approves — the code only proves the
person owns the address. Codes are stored hashed, expire in 10 minutes, allow 5 wrong tries, and
can be resent.

PAN and Aadhaar are **not** format-checked — any non-empty value is accepted (handy for demo sign-ups).
A clean 12-digit Aadhaar is still grouped as 1234 5678 9012 for display; anything else is stored as typed.

Email goes out through **Brevo** (`mailer.py`), a free email API. To turn real email on:

1. Make a free account at brevo.com.
2. Verify a sender address (Settings → Senders) — the confirmation link is emailed to it.
3. Create an API key (Settings → SMTP & API → API Keys); it starts with `xkeysib-`.
4. Copy `.env.example` to `.env` and paste the key and sender in. `.env` is gitignored, so the key
   never enters the repo.

`python server.py` reads `.env` on start. **With no key set it runs in demo mode:** the code is
printed in the server's terminal and shown on the verify screen, so the flow works offline for a
demo. The moment a real key is present, the code is emailed and never shown in the browser.

## Customer profiles

Clicking any customer in the records table opens `/customer/CN-1001`, their record laid out like the
statement a customer sees of their own account: holder details, account details, the balances, every
transaction and any loans. Staff only; a customer who tries the URL is sent back to their own statement.
An admin can freeze or unfreeze the account from here, and every view is audited.

What is hidden there is decided by the same policy engine as everywhere else, so a manager and an admin
see different things on the same page:

| Field | Manager | Admin |
|---|---|---|
| Name, city, type, dates, balances, transactions, loans | Full | Full |
| Card number, Aadhaar, phone | Last 4 | **Full** |
| PAN, account number, address, date of birth, email | Last 4 | Last 4 |

Card number, Aadhaar and PAN all sit at `PII_HIGH`, so the admin's three cannot be opened by sensitivity
level without opening PAN too. `policies.COLUMN_OVERRIDES` names those columns instead, and
`masking.mask_row` takes them as an `overrides` argument. Leak Guard reads the same overrides, so a column
the admin may read in full is also a column the admin may sort or filter on, and PAN stays refused for both.
These rules apply to the records table and the Access policies page as well, not just the profile.

## Known limits

- Masking works on the column names a query returns. The website only runs fixed queries, and
  `leakguard.py` blocks the common bypasses, but it does not parse sub-queries. Do not expose a free-text SQL box.
- Sign-in lock-out is kept in memory, so it resets when the server restarts and is per process.
- Run behind HTTPS in production and set `HTTPS_ONLY=1` so the cookie is marked Secure.
- The tagger was tuned against `ground_truth_tags.json`, so its 100% score is not an independent test.
