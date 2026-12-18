"""Tags sensitive columns. Tags only; masking is done by masking.py.

detect_tags(schema, sample_rows, overrides=None) -> tags
  schema      : {"table": ["col", ...]}
  sample_rows : {"table": [ {col: value} or (v1, v2, ...) in schema order ]}
  tags        : {(table, col): {"type": ..., "level": ..., "reason": ...}}
"""
import re

LEVELS = {
    **dict.fromkeys(["CARD", "AADHAAR", "PAN", "ACCOUNT", "CARD_EXPIRY", "UPI"], "PII_HIGH"),
    **dict.fromkeys(["NAME", "PHONE", "EMAIL", "DOB", "ADDRESS", "NOTES"], "PII"),
    **dict.fromkeys(["BALANCE", "SALARY", "CREDIT_SCORE", "LOAN", "TXN_AMOUNT"],
                    "FINANCIAL_CONFIDENTIAL"),
    "TXN_DATE": "INTERNAL",
}

PATTERNS = {
    "EMAIL": re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    "PAN": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.I),
    "CARD": re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"),
    "AADHAAR": re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)"),
    "PHONE": re.compile(r"(?<!\d)(?:\+91[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\d)"),
}


def luhn_ok(value):
    digits = [int(c) for c in str(value) if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = sum(digits[-1::-2]) + sum(sum(divmod(2 * d, 10)) for d in digits[-2::-2])
    return total % 10 == 0


def _words(name):
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w]


def type_from_name(table, column):
    w = set(_words(column))
    t = set(_words(table))
    joined = "".join(_words(column))
    has = lambda *x: bool(w & set(x))

    if has("notes", "note", "remarks", "comment", "comments", "description"):
        return "NOTES"
    if has("aadhaar", "aadhar"):
        return "AADHAAR"
    if has("pan") or joined in ("panno", "pannumber", "pancard"):
        return "PAN"
    if has("expiry", "exp", "expires") and (has("card") or t & {"card", "cards"}):
        return "CARD_EXPIRY"
    if joined in ("card", "cardno", "cardnum", "cardnumber", "creditcard", "debitcard",
                  "creditcardnumber", "debitcardnumber"):
        return "CARD"
    if joined in ("account", "accountno", "accountnum", "accountnumber", "accno", "acctno") or \
            joined.endswith(("accountno", "accountnumber")):
        return "ACCOUNT"
    if has("upi", "vpa"):
        return "UPI"
    if has("balance", "bal"):
        return "BALANCE"
    if has("salary", "income"):
        return "SALARY"
    if joined in ("creditscore", "cibil", "cibilscore"):
        return "CREDIT_SCORE"
    if has("emi") or (has("loan") and has("amount", "amt")) or (
            t & {"loan", "loans"} and has("amount", "amt", "principal", "outstanding")):
        return "LOAN"
    if t & {"transaction", "transactions", "txn", "txns"} or has("txn", "transaction"):
        if has("amount", "amt"):
            return "TXN_AMOUNT"
        if has("date", "time", "timestamp"):
            return "TXN_DATE"
    if has("email", "mail"):
        return "EMAIL"
    if has("phone", "mobile") or joined in ("contactno", "contactnumber"):
        return "PHONE"
    if has("dob", "birth", "birthdate"):
        return "DOB"
    if has("address", "addr"):
        return "ADDRESS"
    if joined in ("customername", "nomineename", "holdername", "fullname",
                  "firstname", "lastname", "beneficiaryname") or (
            joined == "name" and t & {"customer", "customers", "users", "nominees",
                                      "employee", "employees", "beneficiary", "beneficiaries"}):
        return "NAME"
    return None


def type_from_values(values):
    values = [str(v).strip() for v in values if v not in (None, "")]
    if not values:
        return None
    need = 0.6 * len(values)
    for kind, rx in PATTERNS.items():
        hits = [v for v in values
                if rx.fullmatch(v) and (kind != "CARD" or luhn_ok(v))]
        if len(hits) >= need:
            return kind
    # PII buried inside free text: even one hit is enough
    for v in values:
        if " " in v:
            for kind, rx in PATTERNS.items():
                for m in rx.finditer(v):
                    if m.group() != v and (kind != "CARD" or luhn_ok(m.group())):
                        return "NOTES"
    return None


def _make(kind, reason):
    return {"type": kind, "level": LEVELS[kind], "reason": reason}


def detect_tags(schema, sample_rows, overrides=None):
    """overrides: {(table, col): "TYPE"}; use None as the type to remove a tag."""
    tags = {}
    for table, columns in schema.items():
        rows = sample_rows.get(table, [])
        for i, column in enumerate(columns):
            values = [r.get(column) if hasattr(r, "keys") and isinstance(r, dict)
                      else r[i] for r in rows]
            by_name = type_from_name(table, column)
            by_value = type_from_values(values)
            if by_name:
                reason = "column name"
                if by_name == by_value:
                    reason += " + Luhn" if by_name == "CARD" else " + pattern"
                tags[(table, column)] = _make(by_name, reason)
            elif by_value:
                reason = "Luhn" if by_value == "CARD" else "value pattern"
                tags[(table, column)] = _make(by_value, reason)

    for key, kind in (overrides or {}).items():
        if kind is None:
            tags.pop(key, None)
        elif kind not in LEVELS:
            raise ValueError(f"Unknown tag type: {kind}")
        else:
            tags[key] = _make(kind, "manual override")
    return tags


def accuracy(tags, expected):
    """expected: hand labels {(table, col): "TYPE" or None}."""
    right = sum(tags.get(k, {}).get("type") == v for k, v in expected.items())
    return right / len(expected) if expected else 0.0
