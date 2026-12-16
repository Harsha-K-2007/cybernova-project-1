import os
import tempfile
import unittest

import audit
import tagger

# (table, column, sample value, expected type)
CASES = [
    ("customers", "name", "Ravi Kumar", "NAME"),
    ("customers", "account_no", "501002345678", "ACCOUNT"),
    ("customers", "balance", 52000.5, "BALANCE"),
    ("customers", "card_no", "4111 1111 1111 1111", "CARD"),
    ("customers", "card_expiry", "08/29", "CARD_EXPIRY"),
    ("customers", "aadhaar", "2345 6789 0123", "AADHAAR"),
    ("customers", "pan", "ABCDE1234F", "PAN"),
    ("customers", "phone", "9876543210", "PHONE"),
    ("customers", "email", "ravi@gmail.com", "EMAIL"),
    ("customers", "dob", "1999-04-12", "DOB"),
    ("customers", "address", "12 MG Road, Pune", "ADDRESS"),
    ("customers", "salary", 90000, "SALARY"),
    ("customers", "credit_score", 760, "CREDIT_SCORE"),
    ("loans", "loan_amount", 500000, "LOAN"),
    ("loans", "emi", 12000, "LOAN"),
    ("transactions", "amount", 250, "TXN_AMOUNT"),
    ("transactions", "txn_date", "2026-01-05", "TXN_DATE"),
    ("tickets", "notes", "Call 9876543210", "NOTES"),
    ("tickets", "details", "Card 4111111111111111 blocked", "NOTES"),
    ("tickets", "ref1", "4111111111111111", "CARD"),
    ("tickets", "status", "open", None),
    ("branches", "branch_name", "Main", None),
    ("branches", "ifsc", "SBIN0001234", None),
    ("customers", "account_type", "savings", None),
]


class Tests(unittest.TestCase):
    def test_tags(self):
        schema, row = {}, {}
        for table, col, value, _ in CASES:
            schema.setdefault(table, []).append(col)
            row.setdefault(table, {})[col] = value
        tags = tagger.detect_tags(schema, {t: [r] for t, r in row.items()})
        for table, col, _, expected in CASES:
            with self.subTest(column=f"{table}.{col}"):
                self.assertEqual(tags.get((table, col), {}).get("type"), expected)

    def test_tuple_rows_and_override(self):
        tags = tagger.detect_tags({"t": ["x", "phone"]}, {"t": [("a", "9876543210")]},
                                  overrides={("t", "x"): "NAME", ("t", "phone"): None})
        self.assertEqual(list(tags), [("t", "x")])

    def test_scrub(self):
        out = audit.scrub_sql("SELECT * FROM t WHERE card=4111111111111111 AND "
                              "name='Ravi' AND balance>5000 -- ravi@gmail.com")
        for secret in ("4111", "Ravi", "5000", "gmail"):
            self.assertNotIn(secret, out)

    def test_log_access(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "a.db")
            audit.log_query("u1", "user", "SELECT 1", [("c", "pan")], team="A", db_path=db)
            audit.log_query("u2", "user", "SELECT 2", team="B", status="blocked", db_path=db)
            self.assertEqual(len(audit.get_logs("admin", db_path=db)), 2)
            mine = audit.get_logs("manager", "A", db_path=db)
            self.assertEqual([r["user"] for r in mine], ["u1"])
            self.assertEqual(mine[0]["masked_columns"], ["c.pan"])
            for role in ("user", "manager"):
                with self.assertRaises(PermissionError):
                    audit.get_logs(role, db_path=db)


if __name__ == "__main__":
    unittest.main()
