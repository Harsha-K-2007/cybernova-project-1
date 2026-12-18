# Demo logins (synthetic, local use only)

| Login | Password | Role |
|---|---|---|
| user01 ... user10 | Ua7#k2, Ub3$m9, Uc8@p4, Ud5!r1, Ue2%t6, Uf9&w3, Ug4*y8, Uh6?z5, Ui1=q7, Uj0+n2 (in order) | customer, CN-1001 to CN-1010 |
| manager01, manager02, manager03 | Ma4#x7, Mb9$c2, Mc5@v8 (in order) | manager |
| admin01 | Ad#9Nova! | admin |

Only these 14 work, plus any logins an admin creates on the Users page.
The code stores only salted password hashes (`accounts.py`); this file is the only place the passwords are written down.
