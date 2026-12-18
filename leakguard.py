"""Leak Guard: refuse queries that could reveal a masked value without ever showing it.

masking.py works on the columns a query returns. These tricks get around that, so they are
blocked before the query runs:

  1. Filtering, sorting or grouping on a column the role cannot see in full
     (WHERE card_no LIKE '4111%' lets someone guess a card number digit by digit).
  2. Renaming, wrapping or computing on such a column in the SELECT list
     (SELECT card_no AS x, SUBSTR(card_no, 1, 12), CASE WHEN card_no ...).
  3. Sub-queries, CTEs and UNIONs, which this simple check cannot follow.

A column the role may see in full (action SHOW, whether from its level or from a per-column
exception in policies.py) is never restricted. Columns the tagger did not
tag are treated as visible, the same as masking.mask_row does.

Use:  leakguard.check(sql, role, tags)      raises LeakGuardError, otherwise returns None.
"""
import re

import masking
import policies


class LeakGuardError(ValueError):
    """The query was refused. The message is safe to show to staff."""


_NOISE = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|--[^\n]*|/\*.*?\*/", re.S)
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)?")
_CLAUSE = re.compile(r"\b(where|group\s+by|having|order\s+by|limit|offset)\b", re.I)
_SELECT = re.compile(r"\bselect\b", re.I)
_BARE = re.compile(r"(?:[A-Za-z_]\w*\s*\.\s*)?([A-Za-z_]\w*)")


def _hidden_columns(role, tags):
    """Columns the role may not see in full, taken from the tag dictionary. A column the role's
    policy opens by name (policies.COLUMN_OVERRIDES) counts as visible, so Leak Guard and
    masking.mask_row always agree about what is hidden."""
    overrides = policies.get_column_overrides(role)
    names = set()
    for key in tags:
        col = key[-1] if isinstance(key, tuple) else key
        if not isinstance(col, str):
            continue
        if overrides.get(col) == "SHOW":
            continue
        level = masking.find_tag(col, tags)
        if level and policies.get_action(role, level) != "SHOW":
            names.add(col.lower())
    return names


def _col(word):
    return word.replace(" ", "").split(".")[-1].lower()


def _split_top_level(text):
    parts, depth, cur = [], 0, []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def check(sql, role, tags):
    hidden = _hidden_columns(role, tags)
    if not hidden:
        return
    text = _NOISE.sub(" ", sql).strip().rstrip(";")

    if len(_SELECT.findall(text)) > 1 or re.search(r"\b(union|intersect|except)\b", text, re.I):
        raise LeakGuardError("Sub-queries and UNION are not allowed.")

    m = re.search(r"\bselect\b(.*?)\bfrom\b", text, re.I | re.S)
    if m:
        for item in _split_top_level(m.group(1)):
            used = {_col(w) for w in _WORD.findall(item)} & hidden
            if used and not _BARE.fullmatch(item.strip()):
                raise LeakGuardError(
                    f"'{sorted(used)[0]}' is masked for your role and cannot be renamed or computed on.")

    # everything after the first filtering/sorting keyword up to the end of the query
    first = _CLAUSE.search(text)
    if first:
        tail = text[first.start():]
        if re.search(r"\b(group|order)\s+by\b[^;]*?(?<![\w.])\d+\b", tail, re.I):
            raise LeakGuardError("Sort and group by column name, not by position.")
        for w in _WORD.findall(tail):
            if _col(w) in hidden:
                raise LeakGuardError(
                    f"'{_col(w)}' is masked for your role and cannot be used to filter or sort.")
