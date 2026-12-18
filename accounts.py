"""Logins, roles and access requests. Stored in auth.db, separate from the bank data,
so password hashes never appear in the tables the tagger and masking layer read.

Only the 14 demo logins below exist at first (10 users, 3 managers, 1 admin). An admin can
add more with create_user(). Passwords are stored as salted PBKDF2-SHA256 hashes.
"""
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

AUTH_DB = os.environ.get("AUTH_DB", str(Path(__file__).parent / "auth.db"))
RANK = {"user": 0, "manager": 1, "admin": 2}

# (login_id, password_hash, role, customer_id). Plain-text demo passwords are in README_website.md.
DEMO_USERS = [
    ('user01', 'pbkdf2:sha256:1000000$i3GPrsEr7cjUgT7v$18756747767ea677017fd51d7eca3f61e3bbe419626e811ab039a667662787ed', 'user', 1),
    ('user02', 'pbkdf2:sha256:1000000$15UWrj0Irt5y8MMi$406f10a530dd25c1a93260505f2687bc47744439cc66ffe04b0d9e006f88ba66', 'user', 2),
    ('user03', 'pbkdf2:sha256:1000000$Zp1nwZzM6nQX4k5D$2309e376ea07a59fa7163830b187560305cc5e4fc8c1d90e978ddc2d289ff7e1', 'user', 3),
    ('user04', 'pbkdf2:sha256:1000000$6y63rJGVeXeSvCy5$168915fdab125e385d47fc233192e696d8d5c3e7832c14001635d29d67fd9522', 'user', 4),
    ('user05', 'pbkdf2:sha256:1000000$w9m4wnx2AREdc5xS$0fdf6dadbc04f41d965e1cd8b083186f32a61d206a90a9c3f32e015453459d91', 'user', 5),
    ('user06', 'pbkdf2:sha256:1000000$NlZGvwEVYwOuOHzt$6eeaad9dea3dd2859a502833781586d1087b3a8629d3767c23b02557be07e1fa', 'user', 6),
    ('user07', 'pbkdf2:sha256:1000000$lsL37BS53IDF17P7$3f0a601da009e2522fab078c7778158db10b3387378b8f696ae9df84a2c4669f', 'user', 7),
    ('user08', 'pbkdf2:sha256:1000000$DOuPUn86AXo8mrk0$ef6075750fe69692da1beae8049045abcbc8d18d0e7453556b5e0bce0442da92', 'user', 8),
    ('user09', 'pbkdf2:sha256:1000000$yZugyFv8QLeoYxfF$f7716d7b3e8ada260ed851a89277c3e19bd7c62c2206404819b2088bd7b6a110', 'user', 9),
    ('user10', 'pbkdf2:sha256:1000000$tMScNTtnoy8CkiHD$61de7d113d12bb161c5a20098c62906a7041a57fe22cf4c8088baa004ea740d2', 'user', 10),
    ('manager01', 'pbkdf2:sha256:1000000$zCx9JV6yMCQxBpg2$98beba4bedf21245ab1473da99dbe55cfed180208647e2dcf4ccb0698bc7fbe4', 'manager', None),
    ('manager02', 'pbkdf2:sha256:1000000$EdXiy1LAaa0cIDz9$b103d97080c1cdf3c8a7a3549d3910369c09c3a27f396250106d38e0cc1c0abc', 'manager', None),
    ('manager03', 'pbkdf2:sha256:1000000$rDnNMIGfcbn1zRf2$38c3757633367ae7b2a13f9f3384786096a77cf1a3424384bd301c512d8525bf', 'manager', None),
    ('admin01', 'pbkdf2:sha256:1000000$KvrmpQ2pGxhkgK1g$21947c02fa738313bccbf942773dd7111520d684902660c970d805ca6ba51100', 'admin', None),
]

def _connect():
    con = sqlite3.connect(AUTH_DB, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_auth():
    """Create tables and load the demo logins the first time."""
    with closing(_connect()) as con, con:
        con.execute("""CREATE TABLE IF NOT EXISTS users(
            login_id TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user','manager','admin')),
            customer_id INTEGER, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
        con.execute("""CREATE TABLE IF NOT EXISTS access_requests(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            login_id TEXT NOT NULL REFERENCES users(login_id),
            requested_role TEXT NOT NULL CHECK(requested_role IN ('manager','admin')),
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK(status IN ('pending','approved','denied')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            decided_by TEXT, decided_at TEXT)""")
        con.execute("""CREATE TABLE IF NOT EXISTS signup_requests(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            phone TEXT NOT NULL DEFAULT '', dob TEXT NOT NULL DEFAULT '',
            address TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '',
            pan TEXT NOT NULL DEFAULT '', aadhaar TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','dismissed')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
        # a database made by an earlier version only has name/email/password
        have = {r[1] for r in con.execute("PRAGMA table_info(signup_requests)")}
        for col in ("phone", "dob", "address", "city", "pan", "aadhaar"):
            if col not in have:
                con.execute(f"ALTER TABLE signup_requests ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
        # unverified sign-ups waiting on an email code. A row only becomes a real request in
        # signup_requests once the code is entered, so an unverified email can never reach the admin.
        con.execute("""CREATE TABLE IF NOT EXISTS signup_otps(
            email TEXT PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL DEFAULT '',
            dob TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '',
            city TEXT NOT NULL DEFAULT '', pan TEXT NOT NULL DEFAULT '',
            aadhaar TEXT NOT NULL DEFAULT '', password_hash TEXT NOT NULL,
            otp_hash TEXT NOT NULL, expires_at REAL NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
        con.execute("""CREATE TABLE IF NOT EXISTS frozen_accounts(
            customer_id INTEGER PRIMARY KEY, frozen_by TEXT NOT NULL,
            frozen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
        if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            con.executemany("INSERT INTO users(login_id,password_hash,role,customer_id) VALUES(?,?,?,?)",
                            DEMO_USERS)


# ---- sign in (with a simple lock-out so passwords cannot be guessed quickly) ----------------
_FAILS = {}          # login_id -> (count, locked_until)
MAX_FAILS, LOCK_SECONDS, MAX_TRACKED = 5, 60, 5000


def verify(login_id, password):
    """Return the user row as a dict, or None. Same answer for unknown ID and wrong password."""
    now = time.time()
    count, until = _FAILS.get(login_id, (0, 0))
    if until > now:
        raise PermissionError(f"Too many attempts. Try again in {int(until - now) + 1} seconds.")
    with closing(_connect()) as con:
        row = con.execute("SELECT * FROM users WHERE login_id = ?", (login_id,)).fetchone()
    # always run one hash check so unknown IDs take the same time as wrong passwords
    dummy = DEMO_USERS[0][1]
    ok = check_password_hash(row["password_hash"] if row else dummy, password or "")
    if row and ok:
        _FAILS.pop(login_id, None)
        return {k: row[k] for k in ("login_id", "role", "customer_id")}
    count += 1
    if len(_FAILS) >= MAX_TRACKED and login_id not in _FAILS:     # random IDs must not grow memory forever
        for k in [k for k, (_, u) in _FAILS.items() if u <= now]:
            del _FAILS[k]
        while len(_FAILS) >= MAX_TRACKED:
            del _FAILS[next(iter(_FAILS))]
    _FAILS[login_id] = (count, now + LOCK_SECONDS if count >= MAX_FAILS else 0)
    return None


def get_user(login_id):
    with closing(_connect()) as con:
        row = con.execute("SELECT login_id, role, customer_id FROM users WHERE login_id = ?",
                          (login_id,)).fetchone()
    return dict(row) if row else None


def list_users():
    with closing(_connect()) as con:
        return [dict(r) for r in con.execute(
            "SELECT login_id, role, customer_id, created_at FROM users ORDER BY rowid")]


def create_user(customer_id, password=None, password_hash=None):
    """Admin creates a customer login. Returns (login_id, password). A password is
    generated when none is given and is shown to the admin once, never stored in clear.
    When the customer already chose one at sign-up, pass its hash instead (password is then None)."""
    if password_hash:
        password = None
    else:
        password = password or secrets.token_urlsafe(9)
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
        password_hash = generate_password_hash(password, method="pbkdf2:sha256")
    with closing(_connect()) as con, con:
        n = con.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0] + 1
        login_id = f"user{n:02d}"
        while con.execute("SELECT 1 FROM users WHERE login_id=?", (login_id,)).fetchone():
            n += 1
            login_id = f"user{n:02d}"
        con.execute("INSERT INTO users(login_id,password_hash,role,customer_id) VALUES(?,?,?,?)",
                    (login_id, password_hash, "user", customer_id))
    return login_id, password


# ---- sign-up requests (public form; nothing can sign in until an admin creates the account) ----
MAX_PENDING_SIGNUPS = 200


SIGNUP_FIELDS = ("name", "email", "phone", "dob", "address", "city", "pan", "aadhaar")


OTP_TTL_SECONDS = 600          # a code is good for ten minutes
MAX_OTP_ATTEMPTS = 5           # wrong guesses before the code is thrown away


def _new_code():
    return f"{secrets.randbelow(1000000):06d}"


def _insert_pending(con, details, password_hash):
    """Put a verified sign-up into the admin queue. A second request for an email already waiting
    is ignored, so the form cannot fill the queue with one address."""
    row = {k: details[k] for k in SIGNUP_FIELDS}
    if con.execute("SELECT 1 FROM signup_requests WHERE lower(email)=lower(?) AND status='pending'",
                   (row["email"],)).fetchone():
        return
    if con.execute("SELECT COUNT(*) FROM signup_requests WHERE status='pending'").fetchone()[0] \
            >= MAX_PENDING_SIGNUPS:
        raise ValueError("Sign-ups are busy right now. Please try again later.")
    cols = ",".join(SIGNUP_FIELDS)
    marks = ",".join("?" * len(SIGNUP_FIELDS))
    con.execute(f"INSERT INTO signup_requests({cols},password_hash) VALUES({marks},?)",
                tuple(row[k] for k in SIGNUP_FIELDS) + (password_hash,))


def add_signup(details, password):
    """Queue a sign-up straight away, without an email code. Kept for internal use; the public
    form goes through start_email_verification + verify_email instead."""
    with closing(_connect()) as con, con:
        _insert_pending(con, details, generate_password_hash(password, method="pbkdf2:sha256"))


def start_email_verification(details, password):
    """Hold a sign-up as unverified and return a fresh 6-digit code for the caller to email.
    Only the password hash and the code hash are stored; the plain code lives only in the email."""
    row = {k: details[k] for k in SIGNUP_FIELDS}
    code = _new_code()
    with closing(_connect()) as con, con:
        if con.execute("SELECT 1 FROM signup_requests WHERE lower(email)=lower(?) AND status='pending'",
                       (row["email"],)).fetchone():
            raise ValueError("This email already has a request awaiting approval.")
        # one unverified row per email (a repeat sign-up just refreshes it); cap the rest
        others = con.execute("SELECT COUNT(*) FROM signup_otps WHERE lower(email)<>lower(?)",
                             (row["email"],)).fetchone()[0]
        if others >= MAX_PENDING_SIGNUPS:
            raise ValueError("Sign-ups are busy right now. Please try again later.")
        con.execute(
            "INSERT OR REPLACE INTO signup_otps"
            "(email,name,phone,dob,address,city,pan,aadhaar,password_hash,otp_hash,expires_at,attempts)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,0)",
            (row["email"], row["name"], row["phone"], row["dob"], row["address"], row["city"],
             row["pan"], row["aadhaar"],
             generate_password_hash(password, method="pbkdf2:sha256"),
             generate_password_hash(code, method="pbkdf2:sha256"),
             time.time() + OTP_TTL_SECONDS))
    return code


def resend_code(email):
    """A new code and a fresh ten-minute window for an email still waiting to verify."""
    code = _new_code()
    with closing(_connect()) as con, con:
        n = con.execute("UPDATE signup_otps SET otp_hash=?, expires_at=?, attempts=0 "
                        "WHERE lower(email)=lower(?)",
                        (generate_password_hash(code, method="pbkdf2:sha256"),
                         time.time() + OTP_TTL_SECONDS, email)).rowcount
    if not n:
        raise ValueError("Start the sign-up again \u2014 there is nothing to verify for that email.")
    return code


def verify_email(email, code):
    """Check a code and, if it matches, move the held sign-up into the admin queue.
    Wrong or expired codes raise ValueError with a message for the person."""
    with closing(_connect()) as con, con:
        r = con.execute("SELECT * FROM signup_otps WHERE lower(email)=lower(?)", (email,)).fetchone()
        if not r:
            raise ValueError("Start the sign-up again \u2014 there is nothing to verify for that email.")
        if time.time() > r["expires_at"]:
            con.execute("DELETE FROM signup_otps WHERE email=?", (r["email"],))
            raise ValueError("That code has expired. Ask for a new one.")
        if r["attempts"] >= MAX_OTP_ATTEMPTS:
            con.execute("DELETE FROM signup_otps WHERE email=?", (r["email"],))
            raise ValueError("Too many wrong tries. Start the sign-up again.")
        if not check_password_hash(r["otp_hash"], str(code or "")):
            left = MAX_OTP_ATTEMPTS - (r["attempts"] + 1)
            con.execute("UPDATE signup_otps SET attempts=attempts+1 WHERE email=?", (r["email"],))
            if left <= 0:
                con.execute("DELETE FROM signup_otps WHERE email=?", (r["email"],))
                raise ValueError("Too many wrong tries. Start the sign-up again.")
            raise ValueError(f"That code is not right. {left} tr{'y' if left==1 else 'ies'} left.")
        details = {k: r[k] for k in SIGNUP_FIELDS}
        _insert_pending(con, details, r["password_hash"])
        con.execute("DELETE FROM signup_otps WHERE email=?", (r["email"],))
    return True


def pending_signups():
    with closing(_connect()) as con:
        return [dict(r) for r in con.execute(
            "SELECT id, name, email, phone, dob, address, city, pan, aadhaar, created_at "
            "FROM signup_requests WHERE status='pending' ORDER BY id")]


def get_signup(signup_id):
    with closing(_connect()) as con:
        row = con.execute("SELECT * FROM signup_requests WHERE id=? AND status='pending'",
                          (signup_id,)).fetchone()
    return dict(row) if row else None


def close_signup(signup_id, status):
    with closing(_connect()) as con, con:
        con.execute("UPDATE signup_requests SET status=? WHERE id=? AND status='pending'",
                    (status, signup_id))


# ---- access requests -----------------------------------------------------------------------
def request_access(login_id, role):
    u = get_user(login_id)
    if role not in ("manager", "admin") or not u or RANK[role] <= RANK[u["role"]]:
        raise ValueError("That role is not available to request.")
    with closing(_connect()) as con, con:
        if con.execute("SELECT 1 FROM access_requests WHERE login_id=? AND requested_role=? "
                       "AND status='pending'", (login_id, role)).fetchone():
            raise ValueError("You already have a pending request for that role.")
        con.execute("INSERT INTO access_requests(login_id, requested_role) VALUES(?,?)",
                    (login_id, role))


def pending_requests(login_id=None):
    q = ("SELECT r.id, r.login_id, r.requested_role, r.created_at, u.role AS current_role "
         "FROM access_requests r JOIN users u USING(login_id) WHERE r.status='pending'")
    args = ()
    if login_id:
        q += " AND r.login_id = ?"
        args = (login_id,)
    with closing(_connect()) as con:
        return [dict(r) for r in con.execute(q + " ORDER BY r.id", args)]


def decide(request_id, approve, admin_login):
    with closing(_connect()) as con, con:
        r = con.execute("SELECT * FROM access_requests WHERE id=? AND status='pending'",
                        (request_id,)).fetchone()
        if not r:
            raise ValueError("Request not found or already decided.")
        con.execute("UPDATE access_requests SET status=?, decided_by=?, decided_at=CURRENT_TIMESTAMP "
                    "WHERE id=?", ("approved" if approve else "denied", admin_login, request_id))
        if approve:
            con.execute("UPDATE users SET role=? WHERE login_id=?",
                        (r["requested_role"], r["login_id"]))
        return dict(r)


# ---- account freeze (admin only; checked on every customer request) ---------------------------
def is_frozen(customer_id):
    if customer_id is None:
        return False
    with closing(_connect()) as con:
        return con.execute("SELECT 1 FROM frozen_accounts WHERE customer_id=?",
                           (customer_id,)).fetchone() is not None


def frozen_ids():
    with closing(_connect()) as con:
        return {r[0] for r in con.execute("SELECT customer_id FROM frozen_accounts")}


def set_frozen(customer_id, frozen, admin_login):
    with closing(_connect()) as con, con:
        if frozen:
            con.execute("INSERT OR IGNORE INTO frozen_accounts(customer_id, frozen_by) VALUES(?,?)",
                        (customer_id, admin_login))
        else:
            con.execute("DELETE FROM frozen_accounts WHERE customer_id=?", (customer_id,))


def valid_phone(s):
    return bool(re.fullmatch(r"[6-9]\d{9}", s or ""))
