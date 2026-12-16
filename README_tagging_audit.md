# Tagging and audit

Python 3, standard library only. Test: `python -m unittest test_tagging_audit -v`

```python
from tagger import detect_tags
from audit import log_query, get_logs

tags = detect_tags(schema, sample_rows)        # once, at startup
log_query(user, role, sql, masked_columns, team=team)
log_query(user, role, sql, status="blocked", reason="filter on hidden column", team=team)
rows = get_logs(session_role, session_team)    # admin: all, manager: own team
```

Notes for teammates
- Policies: use the type names in `tagger.LEVELS`.
- Untagged columns are not in `tags`. Review them; do not assume they are safe.
- Aliases (`SELECT card_no AS x`) must be resolved by the masking layer.
- `scrub_sql` reduces leaks in logs; unquoted identifiers are kept as typed.
