"""Builds the website database (site.db) from schema.sql + the 10 hardcoded profiles.

Reuses db.py for connections, so queries still go through the read-only db.run_query().
The only writes are: build_site_db() at start-up and add_customer() when an admin creates a user.
"""
import os
from pathlib import Path

import db
import profiles
import seed

BASE = Path(__file__).parent


def site_db_path() -> str:
    return os.environ.get("DB_PATH", str(BASE / "site.db"))


def build_site_db(reset=False) -> bool:
    """Create site.db if missing (or reset=True). Returns True if it was (re)built."""
    path = Path(site_db_path())
    if path.exists() and not reset:
        return False
    if path.exists():
        path.unlink()
    conn = db._connect(write=True)
    try:
        conn.executescript(db.SCHEMA_FILE.read_text())
        cur = conn.cursor()
        cur.executemany("INSERT INTO branches(branch_id,branch_name,city,ifsc,manager_phone) "
                        "VALUES (?,?,?,?,?)", profiles.BRANCHES)
        cur.executemany("INSERT INTO loans(loan_id,customer_id,loan_type,principal,outstanding,"
                        "interest_rate,status) VALUES (?,?,?,?,?,?,?)", profiles.LOANS)
        txn_id = 0
        for p in profiles.PROFILES:
            cid = p["customer_id"]
            cur.execute("INSERT INTO customers(customer_id,name,email,phone,dob,address,city,pan,aadhaar,"
                        "branch_id,created_on) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (cid, p["name"], p["email"], p["phone"], p["dob"], p["address"],
                         p["city"], p["pan"], p["aadhaar"], p["branch_id"], p["created_on"]))
            cur.execute("INSERT INTO accounts(account_id,customer_id,account_no,account_type,balance,"
                        "opened_on,status) VALUES (?,?,?,?,?,?,?)",
                        (cid, cid, p["account_no"], p["account_type"], p["balance"],
                         p["opened_on"], "active"))
            cur.execute("INSERT INTO cards(card_id,account_id,card_no,expiry,card_type,status) "
                        "VALUES (?,?,?,?,?,?)",
                        (cid, cid, p["card_no"], p["expiry"], p["card_type"], "active"))
            for when, merchant, channel, kind, amount, ref in p["transactions"]:
                txn_id += 1
                cur.execute("INSERT INTO transactions(txn_id,account_id,txn_date,amount,txn_type,merchant,"
                            "channel,reference_no,status) VALUES (?,?,?,?,?,?,?,?,?)",
                            (txn_id, cid, when, amount, kind, merchant, channel, ref, "success"))
        conn.commit()
    finally:
        conn.close()
    return True


def add_customer(name, email, phone, dob, address, city, pan, aadhaar, opening_balance=0.0):
    """Admin-only write path: new customer + savings account + debit card. Returns customer_id.
    Account and card numbers are generated here; PAN and Aadhaar are validated by the caller."""
    import random
    rnd = random.SystemRandom()
    conn = db._connect(write=True)
    try:
        cur = conn.cursor()
        cid = cur.execute("SELECT COALESCE(MAX(customer_id),0)+1 FROM customers").fetchone()[0]
        acc = "".join(rnd.choice("0123456789") for _ in range(12))
        raw = "4" + "".join(rnd.choice("0123456789") for _ in range(14))
        raw += seed.luhn_check_digit(raw)
        card = "-".join(raw[i:i + 4] for i in range(0, 16, 4))
        expiry = f"{rnd.randint(1, 12):02d}/{rnd.randint(29, 33)}"
        cur.execute("INSERT INTO customers(customer_id,name,email,phone,dob,address,city,pan,aadhaar,"
                    "branch_id,created_on) VALUES (?,?,?,?,?,?,?,?,?,?,date('now'))",
                    (cid, name, email, phone, dob, address, city, pan, aadhaar, 1))
        cur.execute("INSERT INTO accounts(account_id,customer_id,account_no,account_type,balance,"
                    "opened_on,status) VALUES (?,?,?,?,?,date('now'),'active')",
                    (cid, cid, acc, "savings", float(opening_balance)))
        cur.execute("INSERT INTO cards(card_id,account_id,card_no,expiry,card_type,status) "
                    "VALUES (?,?,?,?,'debit','active')", (cid, cid, card, expiry))
        conn.commit()
        return cid
    finally:
        conn.close()


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["reset"]:
        build_site_db(reset=True)
        print(f"site.db rebuilt with {len(profiles.PROFILES)} hardcoded customers")
    else:
        print("usage: python site_db.py reset     (rebuilds site.db; auth.db logins are kept)")
