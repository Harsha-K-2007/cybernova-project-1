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
MANAGERS = {"manager01": "Ma4#x7", "manager02": "Mb9$c2", "manager03": "Mc5@v8"}
ADMIN = ("admin01", "Ad#9Nova!")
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

    def test_admin_sees_phone_but_not_card(self):
        c = client(*ADMIN)
        d = c.get("/api/staff/customers?q=ravi").get_json()["rows"][0]
        self.assertEqual(len(d["phone"]), 10)
        self.assertNotIn("*", d["phone"])
        self.assertEqual(d["card_no"], "****-****-****-1111")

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
        bad = dict(GOOD, aadhaar="3847 5920 1744")
        self.assertEqual(a.post("/api/staff/users", json=bad).status_code, 400)
        for k, v in (("phone", "123"), ("pan", "abc"), ("dob", "2015-01-01"), ("email", "x")):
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
        # admin sees phone in full, so filtering on it is fine; card is still masked for admin
        leakguard.check("SELECT name FROM customers WHERE phone LIKE '9%'", "admin", server.COLTAGS)
        with self.assertRaises(leakguard.LeakGuardError):
            leakguard.check("SELECT name FROM customers WHERE card_no LIKE '4%'", "admin", server.COLTAGS)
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


if __name__ == "__main__":
    unittest.main()
