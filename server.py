"""CyberNova website server.   Run:  python server.py   then open http://127.0.0.1:5000

Request flow for every staff query (the logic behind the console):
    login (accounts.py)  ->  role from the server-side session, never from the browser
    -> leakguard.check() refuse filters/aliases on columns the role cannot see in full
    -> db.run_query()    read-only SQL with ? placeholders
    -> tagger            which columns are sensitive (detected once at start-up)
    -> policies          what the viewing role may see for each sensitivity level
    -> masking.mask_row  apply SHOW / PARTIAL / HASH / REDACT row by row
    -> audit.log_query   one audit entry per query, including failures
Customers never go through masking: they only get their own rows, selected by the
customer_id stored in their session.
"""
import os
import re
import secrets

def _load_dotenv(path=".env"):
    """Tiny .env reader so the Brevo key can live in a gitignored file. No dependency needed.
    Values already in the real environment win, so a shell export still overrides the file."""
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))
    except FileNotFoundError:
        pass


_load_dotenv()
from datetime import date, datetime
from pathlib import Path

BASE = Path(__file__).parent

# ---- settings (must be set before masking/db are imported) -------------------------------------
os.environ.setdefault("DB_PATH", str(BASE / "site.db"))
os.environ.setdefault("AUTH_DB", str(BASE / "auth.db"))


def _persistent_secret(env_name, filename):
    """Use the environment variable if set; otherwise create a random secret once and keep it
    in a git-ignored file, so sessions and hashes survive restarts."""
    if os.environ.get(env_name):
        return os.environ[env_name]
    f = BASE / filename
    if not f.exists():
        f.write_text(secrets.token_hex(32))
    return f.read_text().strip()


os.environ["MASKING_SECRET_KEY"] = _persistent_secret("MASKING_SECRET_KEY", ".masking_key")

import accounts  # noqa: E402
import mailer  # noqa: E402
import audit  # noqa: E402
import db  # noqa: E402
import leakguard  # noqa: E402
import masking  # noqa: E402
import policies  # noqa: E402
import seed  # noqa: E402
import site_db  # noqa: E402
from flask import Flask, jsonify, redirect, request, send_from_directory, session  # noqa: E402
from tagger import detect_tags  # noqa: E402

audit.DB_PATH = os.environ.get("AUDIT_DB", str(BASE / "audit.db"))

app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=_persistent_secret("FLASK_SECRET_KEY", ".flask_key"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS_ONLY") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
)
WEB = BASE / "web"

# ---- start-up: databases + tagging ---------------------------------------------------------------
site_db.build_site_db()
accounts.init_auth()
_SCHEMA = db.get_schema()
TAGS = detect_tags(_SCHEMA, {t: db.get_sample_rows(t, 50) for t in _SCHEMA})

# Staff need to recognise a customer, so a name is shown to every staff role. The tagger still
# labels it as personal data; this is the one deliberate display override.
STAFF_TABLES = ("customers", "accounts", "cards")
COLTAGS = {c: t for (tb, c), t in TAGS.items() if tb in STAFF_TABLES}
COLTAGS["name"] = {**COLTAGS["name"], "level": "INTERNAL",
                   "reason": "staff must identify the customer (display override)"}
COL_TABLE = {c: tb for (tb, c) in TAGS if tb in STAFF_TABLES}

FIELDS = [("Customer name", "name"), ("Card number", "card_no"), ("Aadhaar", "aadhaar"),
          ("PAN", "pan"), ("Phone", "phone"), ("Account balance", "balance")]
FROZEN_MSG = "Your account has been frozen. Please contact your branch or customer support."
ACTION_LABEL = {"SHOW": "Full", "PARTIAL": "Last 4", "HASH": "Hashed", "REDACT": "Hidden"}

STAFF_SQL = (
    "SELECT c.customer_id, c.name, c.phone, c.pan, c.aadhaar, a.account_no, a.balance, "
    "k.card_no, a.status FROM customers c JOIN accounts a ON a.customer_id = c.customer_id "
    "LEFT JOIN cards k ON k.account_id = a.account_id")


def display_id(customer_id):
    return f"CN-{1000 + customer_id}"


# ---- helpers ---------------------------------------------------------------------------------
def me():
    u = session.get("user")
    if not u:
        return None
    row = accounts.get_user(u)          # role is re-read every request, so approvals apply at once
    if not row:
        session.clear()
        return None
    view = session.get("view")
    if view not in ("manager", "admin") or accounts.RANK[view] > accounts.RANK[row["role"]]:
        view = row["role"]
    return {**row, "view": view}


def team_of(u):
    return "hq" if u["role"] == "admin" else "main"


def log(u, sql, masked=(), status="allowed", reason=None):
    audit.log_query(u["login_id"], u["role"], sql, masked, status=status, reason=reason,
                    team=team_of(u))


def api(f):
    """Login required; JSON bodies only (blocks cross-site form posts)."""
    from functools import wraps

    @wraps(f)
    def wrapper(*a, **kw):
        u = me()
        if not u:
            return jsonify(error="Please sign in."), 401
        if request.method == "POST" and not request.is_json:
            return jsonify(error="JSON required."), 415
        return f(u, *a, **kw)
    return wrapper


def staff(min_view="manager"):
    def deco(f):
        from functools import wraps

        @wraps(f)
        @api
        def wrapper(u, *a, **kw):
            if u["role"] == "user" or accounts.RANK[u["view"]] < accounts.RANK[min_view]:
                return jsonify(error="Not allowed for your role."), 403
            return f(u, *a, **kw)
        return wrapper
    return deco


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = ("public, max-age=86400" if request.path.startswith("/assets/")
                                     else "no-store")
    return resp


# ---- pages -----------------------------------------------------------------------------------
@app.get("/")
def home():
    u = me()
    if u:
        return redirect("/console" if u["role"] != "user" else "/statement")
    return send_from_directory(WEB, "login.html")


@app.get("/signup")
def signup_page():
    if me():
        return redirect("/")
    return send_from_directory(WEB, "signup.html")


@app.get("/assets/<path:name>")
def assets(name):
    return send_from_directory(WEB / "assets", name)


@app.get("/console")
def console_page():
    u = me()
    if not u:
        return redirect("/")
    if u["role"] == "user":
        return redirect("/statement")
    return send_from_directory(WEB, "console.html")


@app.get("/customer/<path:ref>")
def customer_page(ref):
    """One customer's record, as staff see it. The reference in the URL is only a hint for the
    page; the API call behind it re-checks the role and masks the fields again."""
    u = me()
    if not u:
        return redirect("/")
    if u["role"] == "user":
        return redirect("/statement")
    return send_from_directory(WEB, "profile.html")


@app.get("/statement")
def statement_page():
    u = me()
    if not u:
        return redirect("/")
    if u["customer_id"] is None:
        return redirect("/console")
    return send_from_directory(WEB, "statement.html")


# ---- auth ------------------------------------------------------------------------------------
def _audit_failed_signin(login_id, reason):
    """Log failed sign-ins only for IDs that exist, so random text typed into the ID box
    (sometimes a password) never reaches the audit log."""
    row = accounts.get_user(login_id)
    if row:
        audit.log_query(row["login_id"], row["role"], "EVENT sign-in", status="blocked",
                        reason=reason, team=team_of(row))


@app.post("/api/login")
def login():
    if not request.is_json:
        return jsonify(error="JSON required."), 415
    body = request.get_json(silent=True) or {}
    login_id, password = str(body.get("login_id", "")).strip()[:40], str(body.get("password", ""))[:200]
    try:
        user = accounts.verify(login_id, password)
    except PermissionError as e:
        _audit_failed_signin(login_id, "locked out")
        return jsonify(error=str(e)), 429
    if not user:
        _audit_failed_signin(login_id, "wrong password")
        return jsonify(error="Wrong login ID or password."), 401
    session.clear()
    session.permanent = True
    session["user"] = user["login_id"]
    log(user, "EVENT sign-in")
    return jsonify(ok=True, redirect="/console" if user["role"] != "user" else "/statement")


def _customer_details(b, mine=False):
    """Validate the customer details that both the sign-up form and the admin's Create form send.
    `mine` only changes the wording, so the person signing up reads "your" rather than "the
    customer's". Returns a clean dict ready for site_db.add_customer."""
    you, your = ("you", "your") if mine else ("the customer", "the customer's")
    name = _clean(b, "name", r"[A-Za-z][A-Za-z .'-]{1,59}", f"Enter {your} full name.")
    email = _clean(b, "email", r"[^@\s]+@[^@\s]+\.[^@\s]+", "Enter a valid email address.", 120)
    phone = _clean(b, "phone", r"[6-9]\d{9}", "Phone must be 10 digits starting with 6 to 9.")
    dob = _clean(b, "dob", r"\d{4}-\d{2}-\d{2}", "Enter the date of birth.")
    try:
        born = datetime.strptime(dob, "%Y-%m-%d").date()
    except ValueError:
        raise ValueError("Enter a real date of birth.")
    today = date.today()
    age = today.year - born.year - ((today.month, today.day) < (born.month, born.day))
    if born > today or age < 18:
        raise ValueError(f"{you.capitalize()} must be at least 18.")
    address = _clean(b, "address", None, "Enter the address.", 120)
    city = _clean(b, "city", r"[A-Za-z .'-]{2,40}", "Enter the city.")
    # PAN and Aadhaar are not format-checked — any non-empty value is accepted. A clean 12-digit
    # Aadhaar is still grouped for display; anything else is stored exactly as entered.
    pan = _clean(b, "pan", None, "Enter a PAN.", 20).upper()
    aadhaar = str(b.get("aadhaar", "")).strip()
    if not aadhaar:
        raise ValueError("Enter an Aadhaar number.")
    _digits = re.sub(r"[ -]", "", aadhaar)
    if re.fullmatch(r"\d{12}", _digits):
        aadhaar = f"{_digits[:4]} {_digits[4:8]} {_digits[8:]}"
    _, taken = db.run_query("SELECT COUNT(*) FROM customers WHERE pan = ? OR aadhaar = ?",
                            (pan, aadhaar))
    if taken[0][0]:
        raise ValueError("An account with that PAN or Aadhaar already exists.")
    return dict(name=name, email=email, phone=phone, dob=dob, address=address, city=city,
                pan=pan, aadhaar=aadhaar)


@app.post("/api/signup")
def signup():
    """Public sign-up form. It only records a request: no login exists until an admin reviews it
    and creates the account, so this form can never let anyone sign in by itself. The person's
    login ID is issued by the admin; the email is only a contact detail."""
    if not request.is_json:
        return jsonify(error="JSON required."), 415
    b = request.get_json(silent=True) or {}
    try:
        details = _customer_details(b, mine=True)
        password = str(b.get("password", ""))
        if not 8 <= len(password) <= 128:
            raise ValueError("Password must be 8 to 128 characters.")
        code = accounts.start_email_verification(details, password)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    try:
        how = mailer.send_otp(details["email"], details["name"], code)
    except RuntimeError as e:
        return jsonify(error=str(e)), 502
    # In demo mode (no key set) there is no inbox, so the code is handed back for the page to show.
    return jsonify(ok=True, email=details["email"], demo=(how == "demo"),
                   demo_code=code if how == "demo" else None)


@app.post("/api/signup/verify")
def signup_verify():
    """Second step: the code the person received. Only here does the sign-up reach the admin
    queue, so an unverified email can never create a request, let alone a login."""
    if not request.is_json:
        return jsonify(error="JSON required."), 415
    b = request.get_json(silent=True) or {}
    email = str(b.get("email", "")).strip()
    code = re.sub(r"\s", "", str(b.get("code", "")))
    try:
        accounts.verify_email(email, code)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    return jsonify(ok=True)


@app.post("/api/signup/resend")
def signup_resend():
    """Send a fresh code to an email still waiting to verify."""
    if not request.is_json:
        return jsonify(error="JSON required."), 415
    b = request.get_json(silent=True) or {}
    email = str(b.get("email", "")).strip()
    try:
        code = accounts.resend_code(email)
        how = mailer.send_otp(email, email.split("@")[0], code)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except RuntimeError as e:
        return jsonify(error=str(e)), 502
    return jsonify(ok=True, demo=(how == "demo"), demo_code=code if how == "demo" else None)


@app.post("/api/logout")
def logout():
    u = me()
    if u:
        log(u, "EVENT sign-out")
    session.clear()
    return jsonify(ok=True)


@app.get("/api/session")
@api
def session_info(u):
    mine = accounts.pending_requests(u["login_id"])
    out = {"login_id": u["login_id"], "role": u["role"], "view": u["view"],
           "has_statement": u["customer_id"] is not None,
           "frozen": accounts.is_frozen(u["customer_id"]),
           "pending": [r["requested_role"] for r in mine]}
    if u["view"] == "admin":
        out["requests"] = accounts.pending_requests()
    return jsonify(out)


@app.post("/api/view")
@staff()
def set_view(u):
    role = (request.get_json(silent=True) or {}).get("role")
    if role not in ("manager", "admin") or accounts.RANK[role] > accounts.RANK[u["role"]]:
        return jsonify(error="That role is locked. Request access first."), 403
    session["view"] = role
    log(u, f"EVENT switch view to {role}")
    return jsonify(ok=True)


@app.post("/api/access/request")
@api
def access_request(u):
    role = (request.get_json(silent=True) or {}).get("role")
    try:
        accounts.request_access(u["login_id"], role)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    log(u, f"EVENT requested {role} access")
    return jsonify(ok=True)


@app.post("/api/access/decide")
@staff("admin")
def access_decide(u):
    body = request.get_json(silent=True) or {}
    try:
        r = accounts.decide(int(body.get("id", 0)), bool(body.get("approve")), u["login_id"])
    except (ValueError, TypeError) as e:
        return jsonify(error=str(e)), 400
    log(u, f"EVENT {'approved' if body.get('approve') else 'denied'} {r['requested_role']} "
           f"access for {r['login_id']}")
    return jsonify(ok=True)


# ---- staff console ---------------------------------------------------------------------------
@app.get("/api/staff/customers")
@staff()
def staff_customers(u):
    q = request.args.get("q", "").strip()[:60]
    status = request.args.get("status", "All")
    where, params = [], []
    if q:
        m = re.fullmatch(r"(?i)cn-?(\d+)", q)
        if m:
            where.append("c.customer_id = ?")
            params.append(int(m.group(1)) - 1000)
        else:
            where.append("c.name LIKE ?")
            params.append(f"%{q}%")
    if status in ("active", "dormant", "blocked"):
        where.append("a.status = ?")
        params.append(status)
    sql = STAFF_SQL + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY c.customer_id"
    view = u["view"]
    try:
        leakguard.check(sql, view, COLTAGS)
        cols, rows = db.run_query(sql, params)
        policy = policies.get_policy(view)
        overrides = policies.get_column_overrides(view)
        out, masked = [], set()
        frozen = accounts.frozen_ids()
        debt = {}
        if view == "admin":          # total debt = outstanding loans; shown in the admin view only
            _, drows = db.run_query("SELECT customer_id, SUM(outstanding) FROM loans GROUP BY customer_id")
            debt = {cid: round(total, 2) for cid, total in drows}
        for row in rows:
            raw = dict(zip(cols, row))
            m = masking.mask_row(raw, view, COLTAGS, policy, overrides)
            for c in raw:
                if c in COLTAGS and m[c] != raw[c]:
                    masked.add(f"{COL_TABLE[c]}.{c}")
            m["display_id"] = display_id(raw["customer_id"])
            m["frozen"] = raw["customer_id"] in frozen
            if view == "admin":
                m["total_debt"] = debt.get(raw["customer_id"], 0.0)
            out.append(m)
        log(u, sql, sorted(masked))
        return jsonify(rows=out, masked=sorted(masked), view=view)
    except leakguard.LeakGuardError as e:
        log(u, sql, status="blocked", reason=str(e))
        return jsonify(error=str(e)), 400
    except Exception as e:                                   # never show raw errors to the browser
        log(u, sql, status="error", reason=str(e))
        return jsonify(error="The query failed."), 500


@app.get("/api/staff/customer/<int:cid>")
@staff()
def staff_customer(u, cid):
    """One customer's full record for a manager or an admin, masked by their role. The customer
    is chosen by the URL, never by a query the browser sends, and every read is audited."""
    view = u["view"]
    sql_info = ("SELECT c.name, c.email, c.phone, c.dob, c.address, c.city, c.pan, c.aadhaar, "
                "c.created_on, b.branch_name, b.ifsc, a.account_no, a.account_type, "
                "a.balance, a.opened_on, a.status, k.card_no, k.expiry, k.card_type "
                "FROM customers c JOIN accounts a ON a.customer_id = c.customer_id "
                "JOIN branches b ON b.branch_id = c.branch_id "
                "LEFT JOIN cards k ON k.account_id = a.account_id WHERE c.customer_id = ?")
    sql_txn = ("SELECT t.txn_date, t.merchant, t.channel, t.txn_type, t.amount, t.reference_no, "
               "t.status FROM transactions t JOIN accounts a ON a.account_id = t.account_id "
               "WHERE a.customer_id = ? ORDER BY t.txn_date, t.txn_id")
    sql_loans = ("SELECT loan_type, principal, outstanding, interest_rate, status FROM loans "
                 "WHERE customer_id = ?")
    try:
        c, rows = db.run_query(sql_info, (cid,))
        if not rows:
            log(u, sql_info, status="blocked", reason="no such customer")
            return jsonify(error="No such customer."), 404
        raw = dict(zip(c, rows[0]))
        c, rows = db.run_query(sql_txn, (cid,))
        txns = [dict(zip(c, r)) for r in rows]
        c, rows = db.run_query(sql_loans, (cid,))
        loans = [dict(zip(c, r)) for r in rows]
    except Exception as e:
        log(u, sql_info, status="error", reason=str(e))
        return jsonify(error="That customer record could not be loaded."), 500

    # running balance, worked backwards from today's balance, before anything is masked
    delta = sum(t["amount"] if t["txn_type"] == "credit" else -t["amount"] for t in txns)
    opening = round(raw["balance"] - delta, 2)
    run = opening
    for t in txns:
        run += t["amount"] if t["txn_type"] == "credit" else -t["amount"]
        t["balance_after"] = round(run, 2)

    policy = policies.get_policy(view)
    overrides = policies.get_column_overrides(view)
    info = masking.mask_row(raw, view, COLTAGS, policy, overrides)
    masked = sorted(f"{COL_TABLE[k]}.{k}" for k in raw
                    if k in COLTAGS and info[k] != raw[k])
    log(u, sql_info, masked)
    log(u, sql_txn)
    return jsonify(customer_ref=display_id(cid), view=view, info=info, transactions=txns,
                   loans=loans, masked=masked, frozen=accounts.is_frozen(cid),
                   opening_balance=opening, closing_balance=raw["balance"],
                   total_credits=round(sum(t["amount"] for t in txns if t["txn_type"] == "credit"), 2),
                   total_debits=round(sum(t["amount"] for t in txns if t["txn_type"] == "debit"), 2),
                   period_from=txns[0]["txn_date"][:10] if txns else None,
                   period_to=txns[-1]["txn_date"][:10] if txns else None)


@app.get("/api/staff/audit")
@staff()
def staff_audit(u):
    view = u["view"]
    rows = audit.get_logs(view, "main" if view == "manager" else None, limit=200)
    return jsonify(rows=rows, view=view)


@app.get("/api/staff/policies")
@staff()
def staff_policies(u):
    roles = ["user", "manager", "admin"]
    rows = []
    for label, col in FIELDS:
        tag = COLTAGS[col]
        cells = {"user": "Own data only"}
        for r in ("manager", "admin"):
            over = policies.get_column_overrides(r).get(col)
            cells[r] = ACTION_LABEL[over or policies.get_action(r, tag["level"])]
        rows.append({"field": label, "type": tag["type"], "level": tag["level"],
                     "reason": tag["reason"], **cells})
    return jsonify(roles=roles, rows=rows)


@app.get("/api/staff/users")
@staff("admin")
def staff_users(u):
    return jsonify(users=accounts.list_users())


def _clean(body, key, pattern, msg, maxlen=80):
    v = str(body.get(key, "")).strip()
    if not v or len(v) > maxlen or (pattern and not re.fullmatch(pattern, v)):
        raise ValueError(msg)
    return v


@app.get("/api/staff/signups")
@staff("admin")
def staff_signups(u):
    return jsonify(signups=accounts.pending_signups())


@app.post("/api/staff/signups/dismiss")
@staff("admin")
def staff_signup_dismiss(u):
    try:
        sid = int((request.get_json(silent=True) or {}).get("id"))
    except (TypeError, ValueError):
        return jsonify(error="Unknown request."), 400
    if not accounts.get_signup(sid):
        return jsonify(error="Request not found or already handled."), 404
    accounts.close_signup(sid, "dismissed")
    log(u, "EVENT dismissed a sign-up request")
    return jsonify(ok=True)


@app.post("/api/staff/users")
@staff("admin")
def staff_create_user(u):
    b = request.get_json(silent=True) or {}
    try:
        signup = None
        if b.get("signup_id") not in (None, ""):
            try:
                signup = accounts.get_signup(int(b["signup_id"]))
            except (TypeError, ValueError):
                signup = None
            if not signup:
                raise ValueError("That sign-up request was not found or is already handled.")
            # approving a request uses the details the person filled in themselves
            b = {**signup, **{k: v for k, v in b.items() if str(v).strip() != ""}}
        details = _customer_details(b)
        try:
            opening = round(float(b.get("opening_balance") or 0), 2)
        except (TypeError, ValueError):
            raise ValueError("Opening balance must be a number.")
        if not 0 <= opening <= 10_000_000:
            raise ValueError("Opening balance must be between 0 and 1,00,00,000.")
        password = (b.get("password") or "").strip() or None
        if password and len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
    except ValueError as e:
        return jsonify(error=str(e)), 400
    cid = site_db.add_customer(details["name"], details["email"], details["phone"], details["dob"],
                               details["address"], details["city"], details["pan"],
                               details["aadhaar"], opening)
    if signup and not password:
        # they chose their own password when they signed up, so staff never sees it
        login_id, _ = accounts.create_user(cid, password_hash=signup["password_hash"])
        password = None
    else:
        login_id, password = accounts.create_user(cid, password)
    if signup:
        accounts.close_signup(signup["id"], "approved")
    log(u, f"EVENT created customer {display_id(cid)} and login {login_id}")
    return jsonify(ok=True, login_id=login_id, password=password, customer_id=display_id(cid))


@app.post("/api/staff/freeze")
@staff("admin")
def staff_freeze(u):
    b = request.get_json(silent=True) or {}
    try:
        cid = int(b.get("customer_id"))
    except (TypeError, ValueError):
        return jsonify(error="Unknown customer."), 400
    freeze = b.get("freeze")
    if not isinstance(freeze, bool):
        return jsonify(error="freeze must be true or false."), 400
    _, found = db.run_query("SELECT COUNT(*) FROM customers WHERE customer_id = ?", (cid,))
    if not found[0][0]:
        return jsonify(error="Unknown customer."), 404
    accounts.set_frozen(cid, freeze, u["login_id"])
    log(u, f"EVENT {'froze' if freeze else 'unfroze'} account {display_id(cid)}")
    return jsonify(ok=True, customer_id=display_id(cid), frozen=freeze)


# ---- customer statement (own data only) -----------------------------------------------------
@app.get("/api/me/statement")
@api
def my_statement(u):
    cid = u["customer_id"]                      # from the server-side session, never from the request
    if cid is None:
        return jsonify(error="No customer profile is linked to this login."), 404
    if accounts.is_frozen(cid):                 # checked on every request, so a freeze takes effect at once
        log(u, "EVENT statement blocked, account frozen", status="blocked", reason="account frozen")
        return jsonify(error=FROZEN_MSG, frozen=True), 403
    sql_info = ("SELECT c.name, c.email, c.phone, c.dob, c.address, c.city, c.pan, c.aadhaar, "
                "c.created_on, b.branch_name, b.ifsc, a.account_id, a.account_no, a.account_type, "
                "a.balance, a.opened_on, a.status, k.card_no, k.expiry, k.card_type "
                "FROM customers c JOIN accounts a ON a.customer_id = c.customer_id "
                "JOIN branches b ON b.branch_id = c.branch_id "
                "LEFT JOIN cards k ON k.account_id = a.account_id WHERE c.customer_id = ?")
    sql_txn = ("SELECT t.txn_date, t.merchant, t.channel, t.txn_type, t.amount, t.reference_no, "
               "t.status FROM transactions t JOIN accounts a ON a.account_id = t.account_id "
               "WHERE a.customer_id = ? ORDER BY t.txn_date, t.txn_id")
    sql_loans = ("SELECT loan_type, principal, outstanding, interest_rate, status FROM loans "
                 "WHERE customer_id = ?")
    try:
        c, rows = db.run_query(sql_info, (cid,))
        info = dict(zip(c, rows[0]))
        c, rows = db.run_query(sql_txn, (cid,))
        txns = [dict(zip(c, r)) for r in rows]
        c, rows = db.run_query(sql_loans, (cid,))
        loans = [dict(zip(c, r)) for r in rows]
    except Exception as e:
        log(u, sql_info, status="error", reason=str(e))
        return jsonify(error="The statement could not be loaded."), 500
    # running balance, worked backwards from today's balance
    delta = sum(t["amount"] if t["txn_type"] == "credit" else -t["amount"] for t in txns)
    opening = round(info["balance"] - delta, 2)
    run = opening
    for t in txns:
        run += t["amount"] if t["txn_type"] == "credit" else -t["amount"]
        t["balance_after"] = round(run, 2)
    info.pop("account_id")
    log(u, sql_info)
    log(u, sql_txn)
    return jsonify(customer_ref=display_id(cid), info=info, transactions=txns, loans=loans,
                   opening_balance=opening, closing_balance=info["balance"],
                   total_credits=round(sum(t["amount"] for t in txns if t["txn_type"] == "credit"), 2),
                   total_debits=round(sum(t["amount"] for t in txns if t["txn_type"] == "debit"), 2),
                   period_from=txns[0]["txn_date"][:10] if txns else None,
                   period_to=txns[-1]["txn_date"][:10] if txns else None)


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)),
            debug=False)
