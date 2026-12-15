-- Synthetic bank schema for cybernova (works on SQLite and PostgreSQL).
-- Dates are stored as ISO text (YYYY-MM-DD / YYYY-MM-DD HH:MM:SS) so both
-- backends return the same Python types.

DROP TABLE IF EXISTS support_tickets;
DROP TABLE IF EXISTS beneficiaries;
DROP TABLE IF EXISTS loans;
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS cards;
DROP TABLE IF EXISTS accounts;
DROP TABLE IF EXISTS customers;
DROP TABLE IF EXISTS employees;
DROP TABLE IF EXISTS branches;

CREATE TABLE branches (
    branch_id     INTEGER PRIMARY KEY,
    branch_name   TEXT NOT NULL,
    city          TEXT NOT NULL,
    ifsc          TEXT NOT NULL,
    manager_phone TEXT
);

CREATE TABLE employees (
    emp_id    INTEGER PRIMARY KEY,
    name      TEXT NOT NULL,
    role      TEXT NOT NULL,           -- support_agent | manager | auditor
    email     TEXT,
    branch_id INTEGER REFERENCES branches(branch_id)
);

CREATE TABLE customers (
    customer_id INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    email       TEXT,
    phone       TEXT,
    dob         TEXT,
    address     TEXT,
    city        TEXT,
    pan         TEXT,
    aadhaar     TEXT,
    branch_id   INTEGER REFERENCES branches(branch_id),
    created_on  TEXT
);

CREATE TABLE accounts (
    account_id   INTEGER PRIMARY KEY,
    customer_id  INTEGER NOT NULL REFERENCES customers(customer_id),
    account_no   TEXT NOT NULL,
    account_type TEXT NOT NULL,        -- savings | current | salary
    balance      NUMERIC(14,2) NOT NULL,
    opened_on    TEXT,
    status       TEXT NOT NULL
);

CREATE TABLE cards (
    card_id    INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(account_id),
    card_no    TEXT NOT NULL,
    expiry     TEXT,
    card_type  TEXT,                   -- debit | credit
    status     TEXT
);

CREATE TABLE transactions (
    txn_id       INTEGER PRIMARY KEY,
    account_id   INTEGER NOT NULL REFERENCES accounts(account_id),
    txn_date     TEXT NOT NULL,
    amount       NUMERIC(14,2) NOT NULL,
    txn_type     TEXT NOT NULL,        -- debit | credit
    merchant     TEXT,
    channel      TEXT,                 -- UPI | ATM | POS | NEFT | NETBANKING
    reference_no TEXT,                 -- 16 digits but NOT a card (Luhn-invalid decoy)
    status       TEXT
);

CREATE TABLE loans (
    loan_id       INTEGER PRIMARY KEY,
    customer_id   INTEGER NOT NULL REFERENCES customers(customer_id),
    loan_type     TEXT NOT NULL,
    principal     NUMERIC(14,2) NOT NULL,
    outstanding   NUMERIC(14,2) NOT NULL,
    interest_rate NUMERIC(5,2),
    status        TEXT
);

CREATE TABLE beneficiaries (
    beneficiary_id         INTEGER PRIMARY KEY,
    customer_id            INTEGER NOT NULL REFERENCES customers(customer_id),
    beneficiary_name       TEXT NOT NULL,
    beneficiary_account_no TEXT NOT NULL,
    ifsc                   TEXT
);

CREATE TABLE support_tickets (
    ticket_id   INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(customer_id),
    agent_id    INTEGER NOT NULL REFERENCES employees(emp_id),
    subject     TEXT,
    notes       TEXT,                  -- free text, sometimes contains PII
    status      TEXT,
    created_at  TEXT
);

CREATE INDEX idx_accounts_customer ON accounts(customer_id);
CREATE INDEX idx_cards_account     ON cards(account_id);
CREATE INDEX idx_txn_account       ON transactions(account_id);
CREATE INDEX idx_loans_customer    ON loans(customer_id);
CREATE INDEX idx_tickets_customer  ON support_tickets(customer_id);
