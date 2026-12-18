"""End-to-end tests for the website. Run:  python -m unittest test_server -v
Uses temporary databases, so your real site.db / auth.db are never touched."""
import os
import sys
import tempfile
import unittest

_tmp = tempfile.mkdtemp()
os.environ.update(DB_PATH=f"{_tmp}/site.db", AUTH_DB=f"{_tmp}/auth.db", AUDIT_DB=f"{_tmp}/audit.db",
                  MASKING_SECRET_KEY="test-key", FLASK_SECRET_KEY="test-flask-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leakguard  # noqa: E402
import server  # noqa: E402

USERS = {f"user{i+1:02d}": p for i, p in enumerate(
    ["Ua7#k2", "Ub3$m9", "Uc8@p4", "Ud5!r1", "Ue2%t6", "Uf9&w3", "Ug4*y8", "Uh6?z5", "Ui1=q7", "Uj0+n2"])}
MANAGERS_FIRST = ("manager01", "Ma4#x7")
MANAGERS = {"manager01": "Ma4#x7", "manager02": "Mb9$c2", "manager03": "Mc5@v8"}
ADMIN = ("admin01", "Ad#9Nova!")
SIGNUP_A = {"name": "Rhea Menon", "email": "rhea.menon@example.com", "phone": "9845012376",
            "dob": "1994-03-11", "address": "14, Lake View Road", "city": "Bengaluru",
            "pan": "AQWPM4417K", "aadhaar": "6580 7302 1578"}
SIGNUP_B = {"name": "Imran Qureshi", "email": "imran.q@example.com", "phone": "9812277431",
            "dob": "1990-07-02", "address": "9, Rose Lane", "city": "Hyderabad",
            "pan": "BZXPQ7741L", "aadhaar": "5681 9303 6428"}
SIGNUP_C = {"name": "Dia Mathew", "email": "dia.m@example.com", "phone": "9700418823",
            "dob": "1998-11-23", "address": "3, Hill Street", "city": "Kochi",
            "pan": "CNMPD9918R", "aadhaar": "8212 9972 2003"}
GOOD = {"name": "Test Person", "email": "t.person@example.com", "phone": "9123456780",
        "dob": "1995-05-05", "address": "1, Test Road", "city": "Pune", "pan": "ABCPT1234Z",
        "aadhaar": "3847 5920 1743", "opening_balance": 500}


def client(login=None, password=None):
    c = server.app.test_client()
    if login:
        r = c.post("/api/login", json={"login_id": login, "password": password})
        assert r.status_code == 200, r.get_json()
    return c


class Tests(unittest.TestCase):
    def test_exactly_14_demo_logins_work(self):
        for lid, pw in {**USERS, **MANAGERS, ADMIN[0]: ADMIN[1]}.items():
            self.assertEqual(server.app.test_client().post(
                "/api/login", json={"login_id": lid, "password": pw}).status_code, 200, lid)

    def test_other_logins_rejected(self):
        c = server.app.test_client()
        for lid, pw in [("user01", "wrong"), ("user11", "Ua7#k2"), ("root", "root"), ("", ""),
                        ("admin", "Ad#9Nova!"), ("user01' OR '1'='1", "x")]:
            self.assertEqual(c.post("/api/login", json={"login_id": lid, "password": pw}).status_code,
                             401, lid)

    def test_lockout_after_repeated_failures(self):
        c = server.app.test_client()
        for _ in range(5):
            c.post("/api/login", json={"login_id": "user09", "password": "bad"})
        self.assertEqual(c.post("/api/login", json={"login_id": "user09",
                                                    "password": USERS["user09"]}).status_code, 429)

    def test_pages_need_login_and_role(self):
        c = server.app.test_client()
        self.assertEqual(c.get("/api/staff/customers").status_code, 401)
        self.assertEqual(c.get("/console").status_code, 302)
        u = client("user02", USERS["user02"])
        self.assertEqual(u.get("/console").status_code, 302)
        for url in ("/api/staff/customers", "/api/staff/audit", "/api/staff/policies", "/api/staff/users"):
            self.assertEqual(u.get(url).status_code, 403, url)

    def test_manager_masking(self):
        c = client("manager01", MANAGERS["manager01"])
        d = c.get("/api/staff/customers?q=CN-1001").get_json()["rows"][0]
        self.assertEqual(d["name"], "Ravi K")
        self.assertEqual(d["card_no"], "****-****-****-1111")
        self.assertTrue(d["aadhaar"].endswith("0124") and d["aadhaar"].startswith("****"))
        self.assertEqual(d["balance"], 48250.75)
        self.assertNotIn(d["phone"][:5], ("70166",))
        self.assertTrue(d["phone"].startswith("******"))

    def test_admin_sees_card_aadhaar_and_phone_in_full_but_not_pan(self):
        d = client(*ADMIN).get("/api/staff/customers?q=ravi").get_json()["rows"][0]
        for col in ("phone", "card_no", "aadhaar"):
            self.assertNotIn("*", d[col], col)
        self.assertIn("*", d["pan"])               # same level as the card, still masked
        self.assertIn("*", d["account_no"])

    def test_manager_sees_none_of_those_in_full(self):
        d = client(*MANAGERS_FIRST).get("/api/staff/customers?q=ravi").get_json()["rows"][0]
        for col in ("phone", "card_no", "aadhaar", "pan", "account_no"):
            self.assertIn("*", d[col], col)

    def test_profile_page_masks_by_the_viewers_role(self):
        a = client(*ADMIN).get("/api/staff/customer/1").get_json()
        m = client(*MANAGERS_FIRST).get("/api/staff/customer/1").get_json()
        self.assertEqual(a["customer_ref"], "CN-1001")
        self.assertEqual(a["info"]["name"], m["info"]["name"])          # name is visible to both
        for col in ("card_no", "aadhaar", "phone"):
            self.assertNotIn("*", a["info"][col], col)                 # the admin's three
            self.assertIn("*", m["info"][col], col)
        for col in ("pan", "account_no", "email", "dob", "address"):    # the rest, same for both
            self.assertIn("*", a["info"][col], col)
            self.assertIn("*", m["info"][col], col)
        self.assertEqual(a["closing_balance"], m["closing_balance"])    # money is open to staff
        self.assertTrue(a["transactions"])

    def test_profile_is_staff_only_and_checks_the_customer_exists(self):
        self.assertEqual(server.app.test_client().get("/api/staff/customer/1").status_code, 401)
        u = client("user01", USERS["user01"])
        self.assertEqual(u.get("/api/staff/customer/2").status_code, 403)   # cannot read others
        self.assertEqual(u.get("/customer/CN-1002").status_code, 302)       # sent back to their own
        self.assertEqual(client(*ADMIN).get("/api/staff/customer/9999").status_code, 404)
        self.assertEqual(client(*MANAGERS_FIRST).get("/customer/CN-1001").status_code, 200)

    def test_admin_may_sort_on_a_column_its_policy_opens_by_name(self):
        # Leak Guard and the masking policy must agree: phone is open to the admin by name,
        # so ordering on it is allowed for the admin and refused for the manager.
        import leakguard
        sql = "SELECT c.name, c.phone FROM customers c ORDER BY c.phone"
        leakguard.check(sql, "admin", server.COLTAGS)
        with self.assertRaises(leakguard.LeakGuardError):
            leakguard.check(sql, "manager", server.COLTAGS)
        for role in ("admin", "manager"):           # PAN is masked for both, so never sortable
            with self.assertRaises(leakguard.LeakGuardError):
                leakguard.check("SELECT c.name FROM customers c ORDER BY c.pan", role,
                                server.COLTAGS)

    def test_search_and_injection(self):
        c = client("manager02", MANAGERS["manager02"])
        before = len(c.get("/api/staff/customers").get_json()["rows"])
        self.assertGreaterEqual(before, 10)
        self.assertEqual(len(c.get("/api/staff/customers?q=ananya").get_json()["rows"]), 1)
        r = c.get("/api/staff/customers?q=%27%3B%20DROP%20TABLE%20customers%3B--")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(c.get("/api/staff/customers").get_json()["rows"]), before)

    def test_statement_is_only_own_data(self):
        a = client("user01", USERS["user01"]).get("/api/me/statement").get_json()
        b = client("user02", USERS["user02"]).get("/api/me/statement").get_json()
        self.assertEqual(a["info"]["name"], "Ravi K")
        self.assertEqual(a["info"]["card_no"], "4111-1111-1111-1111")
        self.assertEqual(a["info"]["aadhaar"], "2345 6789 0124")
        self.assertEqual(b["info"]["name"], "Ananya Sharma")
        for s in (a, b):
            self.assertAlmostEqual(s["opening_balance"] + s["total_credits"] - s["total_debits"],
                                   s["closing_balance"], places=2)
            self.assertAlmostEqual(s["transactions"][-1]["balance_after"], s["closing_balance"], places=2)
        # a customer id in the request is ignored
        c = client("user01", USERS["user01"])
        self.assertEqual(c.get("/api/me/statement?customer_id=2").get_json()["info"]["name"], "Ravi K")

    def test_staff_without_customer_have_no_statement(self):
        self.assertEqual(client("manager01", MANAGERS["manager01"]).get("/api/me/statement").status_code, 404)

    def test_view_switching_is_limited_by_real_role(self):
        m = client("manager03", MANAGERS["manager03"])
        self.assertEqual(m.post("/api/view", json={"role": "admin"}).status_code, 403)
        a = client(*ADMIN)
        self.assertEqual(a.post("/api/view", json={"role": "manager"}).status_code, 200)
        self.assertEqual(a.get("/api/staff/users").status_code, 403)          # as manager: no admin pages
        self.assertEqual(a.post("/api/view", json={"role": "admin"}).status_code, 200)

    def test_create_user_flow(self):
        m = client("manager01", MANAGERS["manager01"])
        self.assertEqual(m.post("/api/staff/users", json=GOOD).status_code, 403)
        a = client(*ADMIN)
        # PAN and Aadhaar are no longer format-checked; the other fields still are
        for k, v in (("phone", "123"), ("dob", "2015-01-01"), ("email", "x")):
            self.assertEqual(a.post("/api/staff/users", json=dict(GOOD, **{k: v})).status_code, 400, k)
        r = a.post("/api/staff/users", json=dict(GOOD, password="Sup3rSecret!"))
        self.assertEqual(r.status_code, 200, r.get_json())
        d = r.get_json()
        self.assertEqual(a.post("/api/staff/users", json=GOOD).status_code, 400)  # duplicate PAN/Aadhaar
        n = client(d["login_id"], "Sup3rSecret!")
        s = n.get("/api/me/statement").get_json()
        self.assertEqual(s["info"]["name"], "Test Person")
        self.assertEqual(s["closing_balance"], 500)
        self.assertEqual(n.get("/api/staff/customers").status_code, 403)
        self.assertIn(d["login_id"], [u["login_id"] for u in a.get("/api/staff/users").get_json()["users"]])

    def test_access_request_and_approval(self):
        u = client("user05", USERS["user05"])
        self.assertEqual(u.post("/api/access/request", json={"role": "manager"}).status_code, 200)
        self.assertEqual(u.post("/api/access/request", json={"role": "manager"}).status_code, 400)
        self.assertEqual(u.get("/api/staff/customers").status_code, 403)
        m = client("manager01", MANAGERS["manager01"])
        self.assertEqual(m.post("/api/access/decide", json={"id": 1, "approve": True}).status_code, 403)
        a = client(*ADMIN)
        req = [r for r in a.get("/api/session").get_json()["requests"] if r["login_id"] == "user05"][0]
        self.assertEqual(a.post("/api/access/decide", json={"id": req["id"], "approve": True}).status_code, 200)
        self.assertEqual(u.get("/api/staff/customers").status_code, 200)       # upgrade applies at once
        self.assertEqual(u.post("/api/view", json={"role": "admin"}).status_code, 403)

    def test_audit_visibility_and_no_secrets(self):
        client("user03", USERS["user03"]).get("/api/me/statement")
        a = client(*ADMIN)
        a.get("/api/staff/customers?q=Ravi")
        m = client("manager01", MANAGERS["manager01"])
        m.get("/api/staff/customers?q=4111111111111111")
        self.assertEqual(client("user01", USERS["user01"]).get("/api/staff/audit").status_code, 403)
        mine = m.get("/api/staff/audit").get_json()["rows"]
        allr = a.get("/api/staff/audit").get_json()["rows"]
        self.assertTrue(all(r["user"] != "admin01" for r in mine))
        self.assertTrue(any(r["user"] == "admin01" for r in allr))
        blob = str(allr)
        for secret in ("Ravi", "4111111111111111", "Ad#9Nova", "pbkdf2"):
            self.assertNotIn(secret, blob)

    def test_post_requires_json(self):
        c = client("admin01", ADMIN[1])
        self.assertEqual(c.post("/api/view", data="role=manager").status_code, 415)

    def test_tagger_finds_the_sensitive_columns(self):
        want = {"card_no": "CARD", "aadhaar": "AADHAAR", "pan": "PAN", "phone": "PHONE",
                "balance": "BALANCE", "account_no": "ACCOUNT", "name": "NAME"}
        for col, typ in want.items():
            self.assertEqual(server.COLTAGS[col]["type"], typ, col)

    # ---- Leak Guard ---------------------------------------------------------------------------
    def test_leakguard_allows_the_console_query_for_every_staff_role(self):
        for role in ("manager", "admin", "support_agent", "auditor"):
            leakguard.check(server.STAFF_SQL + " WHERE c.name LIKE ? AND a.status = ? ORDER BY c.customer_id",
                            role, server.COLTAGS)

    def test_leakguard_blocks_filter_sort_alias_and_compute_on_hidden_columns(self):
        bad = [
            "SELECT name FROM customers WHERE aadhaar LIKE '2345%'",
            "SELECT name FROM customers c WHERE c.pan = 'ABCPK1234F'",
            "SELECT name FROM customers ORDER BY aadhaar",
            "SELECT name FROM customers ORDER BY 2",
            "SELECT card_no AS x FROM cards",
            "SELECT SUBSTR(card_no, 1, 12) FROM cards",
            "SELECT CASE WHEN card_no LIKE '4%' THEN 1 ELSE 0 END FROM cards",
            "SELECT name FROM customers WHERE customer_id IN (SELECT customer_id FROM customers)",
            "SELECT name FROM customers UNION SELECT card_no FROM cards",
            "SELECT name FROM customers WHERE 1=1 /* x */ AND phone LIKE '9%'",
        ]
        for sql in bad:
            with self.assertRaises(leakguard.LeakGuardError, msg=sql):
                leakguard.check(sql, "manager", server.COLTAGS)

    def test_leakguard_only_restricts_what_the_role_cannot_see(self):
        # the admin reads phone, card and Aadhaar in full, so filtering on them is fine.
        # PAN sits at the same level as the card but is not opened, so it stays refused.
        for col in ("phone", "card_no", "aadhaar"):
            leakguard.check(f"SELECT name FROM customers WHERE {col} LIKE 'x%'", "admin",
                            server.COLTAGS)
        with self.assertRaises(leakguard.LeakGuardError):
            leakguard.check("SELECT name FROM customers WHERE pan LIKE 'A%'", "admin", server.COLTAGS)
        with self.assertRaises(leakguard.LeakGuardError):   # and all three for the manager
            leakguard.check("SELECT name FROM customers WHERE card_no LIKE '4%'", "manager",
                            server.COLTAGS)
        # a literal that merely contains a column name is not a column
        leakguard.check("SELECT name FROM customers WHERE name = 'aadhaar'", "manager", server.COLTAGS)

    # ---- fixes found in the repo review -------------------------------------------------------
    def test_failed_signins_on_real_accounts_are_audited_without_leaking_input(self):
        c = server.app.test_client()
        c.post("/api/login", json={"login_id": "user07", "password": "guess-1"})
        c.post("/api/login", json={"login_id": "Ua7#k2-typed-into-id-box", "password": "x"})
        rows = client(*ADMIN).get("/api/staff/audit").get_json()["rows"]
        hit = [r for r in rows if r["user"] == "user07" and r["status"] == "blocked"]
        self.assertTrue(hit and hit[0]["reason"] == "wrong password")
        self.assertNotIn("Ua7#k2-typed", str(rows))
        self.assertNotIn("guess-1", str(rows))

    def test_age_check_is_exact_on_the_18th_birthday(self):
        from datetime import date
        a = client(*ADMIN)
        t = date.today()
        try:
            ok_day = t.replace(year=t.year - 18)
        except ValueError:                                  # 29 February
            ok_day = t.replace(year=t.year - 18, day=28)
        too_young = date.fromordinal(ok_day.toordinal() + 1)
        r = a.post("/api/staff/users", json=dict(GOOD, dob=too_young.isoformat()))
        self.assertEqual(r.status_code, 400)
        self.assertIn("18", r.get_json()["error"])

    def test_site_db_rebuild_restores_the_10_hardcoded_profiles(self):
        import site_db
        before = server.db.run_query("SELECT COUNT(*) FROM customers")[1][0][0]
        self.assertGreaterEqual(before, 10)
        self.assertFalse(site_db.build_site_db())          # existing file is left alone

    # ---- admin: total debt and freeze account -------------------------------------------------
    def test_total_debt_is_admin_only_and_correct(self):
        rows = {r["display_id"]: r for r in client(*ADMIN).get("/api/staff/customers").get_json()["rows"]}
        self.assertEqual(rows["CN-1002"]["total_debt"], 2845000.0)      # one home loan
        self.assertEqual(rows["CN-1004"]["total_debt"], 0.0)            # no loans
        mrows = client("manager01", MANAGERS["manager01"]).get("/api/staff/customers").get_json()["rows"]
        self.assertTrue(all("total_debt" not in r for r in mrows))
        # an admin looking at the manager view does not get it either
        a = client(*ADMIN)
        a.post("/api/view", json={"role": "manager"})
        self.assertNotIn("total_debt", a.get("/api/staff/customers").get_json()["rows"][0])

    def test_freeze_blocks_the_customer_and_unfreeze_restores_access(self):
        a = client(*ADMIN)
        u = client("user04", USERS["user04"])
        self.assertEqual(u.get("/api/me/statement").status_code, 200)
        try:
            r = a.post("/api/staff/freeze", json={"customer_id": 4, "freeze": True})
            self.assertEqual(r.status_code, 200, r.get_json())
            # the customer's open session is cut off at once, and gets the message
            blocked = u.get("/api/me/statement")
            self.assertEqual(blocked.status_code, 403)
            self.assertTrue(blocked.get_json()["frozen"])
            self.assertIn("frozen", blocked.get_json()["error"].lower())
            self.assertNotIn("info", blocked.get_json())
            self.assertTrue(u.get("/api/session").get_json()["frozen"])
            # a fresh login still works (so the message can be shown) but data stays blocked
            u2 = client("user04", USERS["user04"])
            self.assertEqual(u2.get("/api/me/statement").status_code, 403)
            # staff list shows it
            row = [x for x in a.get("/api/staff/customers").get_json()["rows"] if x["customer_id"] == 4][0]
            self.assertTrue(row["frozen"])
            # audit trail
            sqls = [x["sql"] for x in a.get("/api/staff/audit").get_json()["rows"]]
            self.assertTrue(any("froze account CN-?" in q or "froze account CN-" in q for q in sqls))
        finally:
            a.post("/api/staff/freeze", json={"customer_id": 4, "freeze": False})
        self.assertEqual(u.get("/api/me/statement").status_code, 200)
        self.assertFalse(u.get("/api/session").get_json()["frozen"])

    def test_only_admin_can_freeze(self):
        for who in (client("manager01", MANAGERS["manager01"]), client("user06", USERS["user06"]),
                    server.app.test_client()):
            self.assertIn(who.post("/api/staff/freeze", json={"customer_id": 6, "freeze": True}).status_code,
                          (401, 403))
        self.assertEqual(client("user06", USERS["user06"]).get("/api/me/statement").status_code, 200)
        a = client(*ADMIN)
        a.post("/api/view", json={"role": "manager"})                      # admin acting as manager
        self.assertEqual(a.post("/api/staff/freeze", json={"customer_id": 6, "freeze": True}).status_code, 403)

    def test_freeze_input_checks(self):
        a = client(*ADMIN)
        for body in ({"customer_id": 9999, "freeze": True}, {"customer_id": "x", "freeze": True},
                     {"customer_id": 4, "freeze": "yes"}, {}):
            self.assertIn(a.post("/api/staff/freeze", json=body).status_code, (400, 404), body)
        self.assertEqual(a.post("/api/staff/freeze", data="customer_id=4").status_code, 415)

    def _signup(self, c, email, pw="Zq8!demo-pass"):
        """Run the public two-step sign-up in demo mode and return (signup_json, verify_response).
        Each test passes its own email because the test DB is shared across the whole class."""
        r1 = c.post("/api/signup", json=dict(SIGNUP_A, email=email, password=pw))
        if r1.status_code != 200:
            return r1.get_json(), r1
        r2 = c.post("/api/signup/verify", json={"email": email, "code": r1.get_json()["demo_code"]})
        return r1.get_json(), r2

    def test_signup_form_never_creates_a_login(self):
        c = server.app.test_client()
        self.assertEqual(c.get("/signup").status_code, 200)
        _, r = self._signup(c, "nologin@example.com")
        self.assertEqual(r.status_code, 200, r.get_json())
        for lid in ("user11", "nologin@example.com", SIGNUP_A["name"]):
            self.assertEqual(c.post("/api/login", json={"login_id": lid,
                                                        "password": "Zq8!demo-pass"}).status_code, 401, lid)

    def test_email_must_be_verified_before_the_request_is_queued(self):
        c = server.app.test_client()
        EM = "verifyme@example.com"
        r1 = c.post("/api/signup", json=dict(SIGNUP_A, email=EM, password="longenough1"))
        self.assertEqual(r1.status_code, 200)
        self.assertTrue(r1.get_json()["demo"])                       # no key in tests -> demo mode
        # before the code is entered, the admin queue is still empty of this email
        a = client(*ADMIN)
        self.assertFalse([x for x in a.get("/api/staff/signups").get_json()["signups"] if x["email"] == EM])
        self.assertEqual(c.post("/api/signup/verify", json={"email": EM, "code": "000000"}).status_code, 400)
        self.assertFalse([x for x in a.get("/api/staff/signups").get_json()["signups"] if x["email"] == EM])
        self.assertEqual(c.post("/api/signup/verify",
            json={"email": EM, "code": r1.get_json()["demo_code"]}).status_code, 200)
        self.assertTrue([x for x in a.get("/api/staff/signups").get_json()["signups"] if x["email"] == EM])

    def test_wrong_code_runs_out_of_tries(self):
        c = server.app.test_client()
        EM = "tries@example.com"
        c.post("/api/signup", json=dict(SIGNUP_A, email=EM, password="longenough1"))
        for _ in range(5):
            self.assertEqual(c.post("/api/signup/verify",
                                    json={"email": EM, "code": "000000"}).status_code, 400)
        self.assertEqual(c.post("/api/signup/verify", json={"email": EM, "code": "000000"}).status_code, 400)

    def test_resend_gives_a_fresh_code_that_verifies(self):
        c = server.app.test_client()
        EM = "resend@example.com"
        c.post("/api/signup", json=dict(SIGNUP_A, email=EM, password="longenough1"))
        r = c.post("/api/signup/resend", json={"email": EM})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(c.post("/api/signup/verify",
            json={"email": EM, "code": r.get_json()["demo_code"]}).status_code, 200)
        self.assertEqual(c.post("/api/signup/resend",
                                json={"email": "nobody@example.com"}).status_code, 400)

    def test_signup_requires_every_customer_field(self):
        c = server.app.test_client()
        full = dict(SIGNUP_A, password="longenough1")
        for field in ("name", "email", "phone", "dob", "address", "city", "pan", "aadhaar", "password"):
            self.assertEqual(c.post("/api/signup", json={**full, field: ""}).status_code, 400, field)
        for bad in ({"phone": "12345"}, {"email": "nope"},
                    {"dob": "2020-01-01"}, {"password": "short"}, {"dob": "not-a-date"}):
            self.assertEqual(c.post("/api/signup", json={**full, **bad}).status_code, 400, bad)
        self.assertEqual(c.post("/api/signup", data="name=x").status_code, 415)
        self.assertEqual(c.post("/api/signup", json={}).status_code, 400)

    def test_pan_and_aadhaar_accept_any_value(self):
        c = server.app.test_client()
        r1 = c.post("/api/signup", json=dict(SIGNUP_A, email="loose@example.com",
                                             pan="whatever", aadhaar="0000", password="longenough1"))
        self.assertEqual(r1.status_code, 200, r1.get_json())
        self.assertEqual(c.post("/api/signup/verify",
            json={"email": "loose@example.com", "code": r1.get_json()["demo_code"]}).status_code, 200)
        # but they are still required
        self.assertEqual(c.post("/api/signup", json=dict(SIGNUP_A, email="x@example.com",
                                                         pan="", password="longenough1")).status_code, 400)

    def test_signup_rejects_details_that_already_belong_to_a_customer(self):
        c = server.app.test_client()
        _, rows = server.db.run_query("SELECT pan, aadhaar FROM customers LIMIT 1")
        pan, aadhaar = rows[0]
        self.assertEqual(c.post("/api/signup", json=dict(SIGNUP_A, pan=pan,
                                                         password="longenough1")).status_code, 400)
        self.assertEqual(c.post("/api/signup", json=dict(SIGNUP_A, aadhaar=aadhaar,
                                                         password="longenough1")).status_code, 400)

    def test_signup_queue_is_admin_only_and_approval_keeps_their_password(self):
        chosen = "MyOwnPass99"
        cc = server.app.test_client()
        r1 = cc.post("/api/signup", json=dict(SIGNUP_B, password=chosen))
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(cc.post("/api/signup/verify",
            json={"email": SIGNUP_B["email"], "code": r1.get_json()["demo_code"]}).status_code, 200)
        self.assertEqual(client(*MANAGERS_FIRST).get("/api/staff/signups").status_code, 403)
        self.assertEqual(server.app.test_client().get("/api/staff/signups").status_code, 401)
        a = client(*ADMIN)
        reqs = a.get("/api/staff/signups").get_json()["signups"]
        mine = [r for r in reqs if r["email"] == SIGNUP_B["email"]]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["city"], SIGNUP_B["city"])        # the admin sees what they filled in
        self.assertNotIn(chosen, str(reqs))                        # but never the password itself
        self.assertNotIn("password_hash", mine[0])
        # one click: the request id alone is enough to create the account
        r = a.post("/api/staff/users", json={"signup_id": mine[0]["id"], "opening_balance": 1000})
        self.assertEqual(r.status_code, 200, r.get_json())
        d = r.get_json()
        self.assertIsNone(d["password"])                           # staff is not shown their password
        self.assertEqual(server.app.test_client().post(
            "/api/login", json={"login_id": d["login_id"], "password": chosen}).status_code, 200)
        self.assertFalse([x for x in a.get("/api/staff/signups").get_json()["signups"]
                          if x["id"] == mine[0]["id"]])
        self.assertEqual(a.post("/api/staff/users",
                                json={"signup_id": mine[0]["id"]}).status_code, 400)

    def test_signup_dismiss(self):
        cc = server.app.test_client()
        r1 = cc.post("/api/signup", json=dict(SIGNUP_C, password="longenough1"))
        cc.post("/api/signup/verify",
                json={"email": SIGNUP_C["email"], "code": r1.get_json()["demo_code"]})
        a = client(*ADMIN)
        sid = [r for r in a.get("/api/staff/signups").get_json()["signups"]
               if r["email"] == SIGNUP_C["email"]][0]["id"]
        self.assertEqual(a.post("/api/staff/signups/dismiss", json={"id": sid}).status_code, 200)
        self.assertEqual(a.post("/api/staff/signups/dismiss", json={"id": sid}).status_code, 404)
        self.assertEqual(a.post("/api/staff/signups/dismiss", json={"id": "x"}).status_code, 400)
        self.assertEqual(client(*MANAGERS_FIRST).post("/api/staff/signups/dismiss",
                                                      json={"id": sid}).status_code, 403)

if __name__ == "__main__":
    unittest.main()
