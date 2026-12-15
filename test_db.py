"""Quick checks for the database layer. Run: python test_db.py"""
import re
import db
from seed import luhn_valid, verhoeff_valid

def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    assert ok, name

schema = db.get_schema()
check("9 tables", len(schema) == 9)

cols, rows = db.run_query("SELECT COUNT(*) FROM transactions")
check("100k transactions", rows[0][0] == 100_000)

cols, rows = db.run_query("SELECT name, aadhaar FROM customers WHERE customer_id = ?", (1,))
check("params work, demo customer is Ravi K", rows[0][0] == "Ravi K")

cols, rows = db.run_query("SELECT card_no FROM cards")
check("all card numbers Luhn-valid", all(luhn_valid(r[0]) for r in rows))
cols, rows = db.run_query("SELECT card_no FROM cards WHERE account_id = 1")
check("demo card is 4111-1111-1111-1111", rows[0][0] == "4111-1111-1111-1111")

cols, rows = db.run_query("SELECT aadhaar FROM customers")
check("all Aadhaar Verhoeff-valid", all(verhoeff_valid(r[0].replace(" ", "")) for r in rows))
cols, rows = db.run_query("SELECT pan FROM customers")
check("all PAN match format", all(re.fullmatch(r"[A-Z]{3}P[A-Z]\d{4}[A-Z]", r[0]) for r in rows))
cols, rows = db.run_query("SELECT reference_no FROM transactions LIMIT 5000")
check("reference_no decoys are NOT Luhn-valid", not any(luhn_valid(r[0]) for r in rows))
cols, rows = db.run_query("SELECT COUNT(*) FROM support_tickets WHERE notes LIKE '%PAN%' OR notes LIKE '%Aadhaar%' OR notes LIKE '%mobile%'")
check("free-text tickets contain PII", rows[0][0] > 0)
cols, rows = db.run_query("SELECT COUNT(*) FROM customers WHERE name LIKE '%a%'")
check("LIKE with % works", rows[0][0] > 0)

for bad in ["DELETE FROM customers", "UPDATE accounts SET balance = 0",
            "SELECT 1; DROP TABLE customers", "DROP TABLE cards", "INSERT INTO branches VALUES (99,'x','x','x','x')"]:
    try:
        db.run_query(bad); check(f"blocks: {bad}", False)
    except ValueError:
        check(f"blocks: {bad}", True)

before = db.table_checksums()
for _ in range(20):
    db.run_query("SELECT * FROM customers LIMIT 5")
check("checksums unchanged after queries", before == db.table_checksums())

s = db.get_sample_rows("customers", 5)
check("sample rows are dicts with 11 keys", len(s) == 5 and len(s[0]) == 11)
try:
    db.get_sample_rows("customers; DROP TABLE cards"); check("table-name injection blocked", False)
except ValueError:
    check("table-name injection blocked", True)

print("\nAll checks passed.")
