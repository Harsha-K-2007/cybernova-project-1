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
| Create customer logins, approve access requests | no | no | yes |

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

## Known limits

- Masking works on the column names a query returns. The website only runs fixed queries, and
  `leakguard.py` blocks the common bypasses, but it does not parse sub-queries. Do not expose a free-text SQL box.
- Sign-in lock-out is kept in memory, so it resets when the server restarts and is per process.
- Run behind HTTPS in production and set `HTTPS_ONLY=1` so the cookie is marked Secure.
- The tagger was tuned against `ground_truth_tags.json`, so its 100% score is not an independent test.
