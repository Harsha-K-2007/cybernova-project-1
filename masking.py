"""
Masking module for the banking database.

Supports:
1. SHOW
2. PARTIAL
3. HASH
4. REDACT
"""

import hmac
import hashlib
import os


# Secret key used for secure hashing
SECRET_KEY = os.environ.get("MASKING_SECRET_KEY")

if SECRET_KEY:
    SECRET_KEY = SECRET_KEY.encode("utf-8")


# Completely hide sensitive data
def redact(value):
    if value is None:
        return None

    return "*" * len(str(value))


# Partially hide sensitive data
def partial_mask(value, column=""):

    if value is None:
        return None

    value = str(value)
    column = column.lower()

    # Email masking
    if "email" in column:
        if "@" in value:
            name, domain = value.split("@", 1)
            return name[:1] + "****@" + domain
        return "****"

    # Phone, card, Aadhaar, PAN and account masking: keep the last 4 characters and the
    # separators (dashes, spaces) so a card reads ****-****-****-1111
    return _keep_last_four(value)


def _keep_last_four(value):
    kept, out = 0, []
    for ch in reversed(value):
        if not ch.isalnum():
            out.append(ch)
        elif kept < 4:
            out.append(ch)
            kept += 1
        else:
            out.append("*")
    return "".join(reversed(out))


# Secure hashing using HMAC-SHA256
def hash_value(value):

    if value is None:
        return None

    if not SECRET_KEY:
        raise ValueError(
            "MASKING_SECRET_KEY environment variable is required"
        )

    value = str(value)

    return hmac.new(
        SECRET_KEY,
        value.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


# Get sensitivity level from a tag
def get_sensitivity(tag):

    if isinstance(tag, dict):
        return (
            tag.get("sensitivity")
            or tag.get("tag")
            or tag.get("level")
        )

    return tag


# Find the sensitivity tag for a column
def find_tag(column, tags):

    # Direct column name
    if column in tags:
        return get_sensitivity(tags[column])

    # Table-column tuple keys
    for key, value in tags.items():

        if isinstance(key, tuple) and key[-1] == column:
            return get_sensitivity(value)

    # Nested table-column dictionaries
    for table_tags in tags.values():

        if isinstance(table_tags, dict) and column in table_tags:
            return get_sensitivity(table_tags[column])

    return None


# Apply masking based on role and policy
def mask_row(row, role, tags, policy, overrides=None):
    """`overrides` is an optional {column: action} map that wins over the policy for that
    column only, so a role can be given one field in full without opening its whole level."""

    overrides = overrides or {}
    masked_row = {}

    for column, value in row.items():

        sensitivity = find_tag(column, tags)

        # Leave untagged columns unchanged
        if sensitivity is None:
            masked_row[column] = value
            continue

        # Find the action for this role, letting a per-column exception win
        action = overrides.get(column) or policy.get(sensitivity, "REDACT")

        if action == "SHOW":
            masked_row[column] = value

        elif action == "PARTIAL":
            masked_row[column] = partial_mask(value, column)

        elif action == "HASH":
            masked_row[column] = hash_value(value)

        elif action == "REDACT":
            masked_row[column] = redact(value)

        else:
            raise ValueError(
                f"Unknown masking action: {action}"
            )

    return masked_row
