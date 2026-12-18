"""
Role-based masking policies for the banking database.

Roles:
  Original design (Round 1 deck):  support_agent, manager, auditor
  Website:                         manager, admin (staff console, masked by these policies)
                                   user (a customer; sees only their own records, so there is
                                   no policy for it and get_policy("user") raises on purpose)

Actions:
SHOW, PARTIAL, HASH, REDACT
"""

# Available roles
ROLES = [
    "support_agent",
    "manager",
    "auditor",
    "admin"
]

# Available masking actions
ACTIONS = [
    "SHOW",
    "PARTIAL",
    "HASH",
    "REDACT"
]

# Sensitivity levels
SENSITIVITY_LEVELS = [
    "PII_HIGH",
    "PII",
    "FINANCIAL_CONFIDENTIAL",
    "INTERNAL"
]


# Role-based masking policies
POLICIES = {

    "support_agent": {
        "PII_HIGH": "PARTIAL",
        "PII": "PARTIAL",
        "FINANCIAL_CONFIDENTIAL": "REDACT",
        "INTERNAL": "SHOW"
    },

    # Website roles. Customers ("user") see only their own data, never through a policy.
    # Manager: identifiers and contact details masked, money visible.
    "manager": {
        "PII_HIGH": "PARTIAL",
        "PII": "PARTIAL",
        "FINANCIAL_CONFIDENTIAL": "SHOW",
        "INTERNAL": "SHOW"
    },

    # Admin: identifiers masked, contact details and money visible.
    "admin": {
        "PII_HIGH": "PARTIAL",
        "PII": "SHOW",
        "FINANCIAL_CONFIDENTIAL": "SHOW",
        "INTERNAL": "SHOW"
    },

    "auditor": {
        "PII_HIGH": "HASH",
        "PII": "HASH",
        "FINANCIAL_CONFIDENTIAL": "HASH",
        "INTERNAL": "SHOW"
    }
}


def get_policy(role):
    """
    Returns masking policy for the given role.
    """

    role = role.lower()

    if role not in POLICIES:
        raise ValueError(f"Unknown role: {role}")

    return POLICIES[role].copy()


def get_action(role, sensitivity):
    """
    Returns the masking action based on role and sensitivity.
    """

    policy = get_policy(role)

    if sensitivity not in SENSITIVITY_LEVELS:
        raise ValueError(f"Unknown sensitivity level: {sensitivity}")

    action = policy[sensitivity]

    if action not in ACTIONS:
        raise ValueError(f"Invalid masking action: {action}")

    return action
