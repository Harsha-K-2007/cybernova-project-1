"""Synthetic data generator for the cybernova bank database.

All data is randomly generated with a fixed seed, so every run produces the
same database. No real customer data is used. Card numbers pass the Luhn check,
Aadhaar numbers pass the Verhoeff check, PANs follow the AAAAA9999A format.
"""
import random
from datetime import date, datetime, timedelta

SEED = 2026
N_BRANCHES, N_EMPLOYEES, N_CUSTOMERS = 12, 25, 1000
N_TRANSACTIONS = 100_000

FIRST = ["Aarav", "Vivaan", "Aditya", "Sai", "Arjun", "Rohan", "Karthik", "Ravi",
         "Suresh", "Anil", "Vikram", "Manoj", "Ananya", "Diya", "Priya", "Sneha",
         "Lakshmi", "Kavya", "Meera", "Pooja", "Divya", "Neha", "Swati", "Ishita"]
LAST = ["Reddy", "Sharma", "Patel", "Kumar", "Rao", "Naidu", "Iyer", "Nair",
        "Gupta", "Singh", "Verma", "Das", "Chowdary", "Mehta", "Joshi", "Menon"]
CITIES = [("Hyderabad", "Telangana"), ("Bengaluru", "Karnataka"), ("Chennai", "Tamil Nadu"),
          ("Mumbai", "Maharashtra"), ("Pune", "Maharashtra"), ("Delhi", "Delhi"),
          ("Kolkata", "West Bengal"), ("Vijayawada", "Andhra Pradesh")]
MERCHANTS = ["Amazon", "Flipkart", "Swiggy", "Zomato", "BigBasket", "IRCTC", "Uber",
             "Reliance Fresh", "DMart", "Airtel", "Jio", "Apollo Pharmacy", "BookMyShow",
             "Myntra", "Petrol Pump", "Electricity Board"]
CHANNELS = ["UPI", "ATM", "POS", "NEFT", "NETBANKING"]
SUBJECTS = ["Card blocked", "Balance mismatch", "Update mobile number", "Statement request",
            "Failed UPI payment", "Loan EMI query", "Cheque book request", "Address change"]

# ---- Verhoeff (Aadhaar check digit) ------------------------------------
_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],
      [3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],
      [6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],
      [9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],
      [8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],
      [2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0,4,3,2,1,5,6,7,8,9]

def verhoeff_check_digit(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])

def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0

# ---- Luhn (card numbers) -----------------------------------------------
def luhn_check_digit(partial: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(partial)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)

def luhn_valid(num: str) -> bool:
    digits = num.replace("-", "").replace(" ", "")
    return luhn_check_digit(digits[:-1]) == digits[-1]

# ---- value generators ---------------------------------------------------
def gen_card(r, forced=None):
    raw = forced or (r.choice(["4", "51", "52", "53", "35"]) + "".join(r.choice("0123456789") for _ in range(14)))
    raw = raw[:15]
    raw += luhn_check_digit(raw)
    return "-".join(raw[i:i + 4] for i in range(0, 16, 4))

def gen_aadhaar(r):
    base = str(r.randint(2, 9)) + "".join(r.choice("0123456789") for _ in range(10))
    num = base + verhoeff_check_digit(base)
    return f"{num[:4]} {num[4:8]} {num[8:]}"

def gen_pan(r, surname):
    up = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return "".join(r.choice(up) for _ in range(3)) + "P" + surname[0].upper() + \
        "".join(r.choice("0123456789") for _ in range(4)) + r.choice(up)

def gen_phone(r):
    num = str(r.choice("6789")) + "".join(r.choice("0123456789") for _ in range(9))
    return r.choice([num, num, f"+91-{num}", f"+91 {num[:5]} {num[5:]}"])

def gen_ref(r):
    """16-digit reference that is deliberately NOT Luhn-valid (false-positive decoy)."""
    while True:
        s = "".join(r.choice("0123456789") for _ in range(16))
        if not luhn_valid(s):
            return s

def gen_acc_no(r):
    return "".join(r.choice("0123456789") for _ in range(r.choice([11, 12, 14])))

def gen_ifsc(r, i):
    return f"{r.choice(['HDFC', 'SBIN', 'ICIC', 'UTIB'])}0{i:06d}"[:11]

def iso_date(d):
    return d.strftime("%Y-%m-%d")

# ---- main entry ---------------------------------------------------------
def seed(insert):
    """insert(table, columns, rows) is supplied by db.py for each backend."""
    r = random.Random(SEED)
    today = date(2026, 12, 1)

    branches = []
    for i in range(1, N_BRANCHES + 1):
        city = CITIES[(i - 1) % len(CITIES)][0]
        branches.append((i, f"{city} Main Branch {i}", city, gen_ifsc(r, i), gen_phone(r)))
    insert("branches", ["branch_id", "branch_name", "city", "ifsc", "manager_phone"], branches)

    roles = ["support_agent"] * 18 + ["manager"] * 4 + ["auditor"] * 3
    employees = []
    for i in range(1, N_EMPLOYEES + 1):
        nm = f"{r.choice(FIRST)} {r.choice(LAST)}"
        employees.append((i, nm, roles[i - 1], f"{nm.lower().replace(' ', '.')}@cybernovabank.example",
                          r.randint(1, N_BRANCHES)))
    insert("employees", ["emp_id", "name", "role", "email", "branch_id"], employees)
    agent_ids = [e[0] for e in employees if e[2] == "support_agent"]

    customers, accounts, cards = [], [], []
    acc_id = card_id = 0
    for cid in range(1, N_CUSTOMERS + 1):
        if cid == 1:  # fixed demo customer, matches the PPT worked example
            name, pan = "Ravi K", "ABCPK1234F"
            aadhaar, city = "2345 6789 0124", "Hyderabad"
            aadhaar = aadhaar[:-1] + verhoeff_check_digit(aadhaar.replace(" ", "")[:-1])
        else:
            fn, ln = r.choice(FIRST), r.choice(LAST)
            name, pan = f"{fn} {ln}", gen_pan(r, ln)
            aadhaar, city = gen_aadhaar(r), r.choice(CITIES)[0]
        slug = name.lower().replace(" ", ".")
        dob = iso_date(date(1960, 1, 1) + timedelta(days=r.randint(0, 14000)))
        customers.append((cid, name, f"{slug}{cid}@example.com", gen_phone(r), dob,
                          f"{r.randint(1, 99)}-{r.randint(1, 60)}, {r.choice(['MG Road', 'Park Street', 'Gandhi Nagar', 'Lake View Colony'])}",
                          city, pan, aadhaar, r.randint(1, N_BRANCHES),
                          iso_date(today - timedelta(days=r.randint(200, 3000)))))
        for _ in range(1 if r.random() < 0.75 else 2):
            acc_id += 1
            bal = 48250.75 if acc_id == 1 else round(r.uniform(500, 900000), 2)
            accounts.append((acc_id, cid, gen_acc_no(r), r.choice(["savings", "savings", "current", "salary"]),
                             bal, iso_date(today - timedelta(days=r.randint(100, 3000))),
                             r.choice(["active"] * 9 + ["dormant"])))
            if acc_id == 1 or r.random() < 0.85:
                card_id += 1
                card = gen_card(r, "411111111111111") if acc_id == 1 else gen_card(r)
                cards.append((card_id, acc_id, card,
                              f"{r.randint(1, 12):02d}/{r.randint(27, 32)}",
                              r.choice(["debit", "debit", "credit"]), r.choice(["active"] * 9 + ["blocked"])))
    insert("customers", ["customer_id", "name", "email", "phone", "dob", "address", "city",
                         "pan", "aadhaar", "branch_id", "created_on"], customers)
    insert("accounts", ["account_id", "customer_id", "account_no", "account_type", "balance",
                        "opened_on", "status"], accounts)
    insert("cards", ["card_id", "account_id", "card_no", "expiry", "card_type", "status"], cards)

    # transactions (~100k), inserted in chunks
    cols = ["txn_id", "account_id", "txn_date", "amount", "txn_type", "merchant",
            "channel", "reference_no", "status"]
    n_acc = len(accounts)
    start = datetime(2025, 1, 1)
    chunk = []
    for tid in range(1, N_TRANSACTIONS + 1):
        ts = start + timedelta(seconds=r.randint(0, 700 * 86400))
        chunk.append((tid, r.randint(1, n_acc), ts.strftime("%Y-%m-%d %H:%M:%S"),
                      round(r.uniform(10, 50000), 2), r.choice(["debit", "debit", "credit"]),
                      r.choice(MERCHANTS), r.choice(CHANNELS), gen_ref(r),
                      r.choice(["success"] * 18 + ["failed", "pending"])))
        if len(chunk) == 10_000:
            insert("transactions", cols, chunk)
            chunk = []
    if chunk:
        insert("transactions", cols, chunk)

    loans = []
    for lid in range(1, 401):
        principal = round(r.uniform(50000, 5000000), 2)
        loans.append((lid, r.randint(1, N_CUSTOMERS), r.choice(["home", "car", "personal", "education"]),
                      principal, round(principal * r.uniform(0.1, 1.0), 2),
                      round(r.uniform(7.5, 16.0), 2), r.choice(["active"] * 4 + ["closed"])))
    insert("loans", ["loan_id", "customer_id", "loan_type", "principal", "outstanding",
                     "interest_rate", "status"], loans)

    bens = []
    for bid in range(1, 1501):
        bens.append((bid, r.randint(1, N_CUSTOMERS), f"{r.choice(FIRST)} {r.choice(LAST)}",
                     gen_acc_no(r), gen_ifsc(r, r.randint(1, 999999))))
    insert("beneficiaries", ["beneficiary_id", "customer_id", "beneficiary_name",
                             "beneficiary_account_no", "ifsc"], bens)

    tickets = []
    for tid in range(1, 601):
        cid = r.randint(1, N_CUSTOMERS)
        c = customers[cid - 1]
        if r.random() < 0.3:   # free-text notes that leak PII (tests the known limitation)
            notes = r.choice([
                f"Verified identity using PAN {c[7]}. Customer asked to call back.",
                f"Customer shared alternate mobile {gen_phone(r)} for OTP.",
                f"Caller read out Aadhaar {c[8]} for KYC re-check.",
            ])
        else:
            notes = r.choice(["Issue resolved on first call.", "Escalated to branch manager.",
                              "Waiting for customer documents.", "Advised to visit nearest branch."])
        tickets.append((tid, cid, r.choice(agent_ids), r.choice(SUBJECTS), notes,
                        r.choice(["open", "resolved", "resolved", "escalated"]),
                        (datetime(2026, 11, 1) + timedelta(minutes=r.randint(0, 40 * 1440))).strftime("%Y-%m-%d %H:%M:%S")))
    insert("support_tickets", ["ticket_id", "customer_id", "agent_id", "subject", "notes",
                               "status", "created_at"], tickets)
