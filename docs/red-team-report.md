# SecureShop: Red Team Penetration Test Report

Testers (Red Team): Selim, Lojain, Hossam · Target: SecureShop built by the Blue Team (Patrick, Danial, Menna)
Owner of this report: Hossam

## 1. Scope and rules

- **Target:** http://localhost:5000 on the team laptop, fresh database (`flask --app run init-db`).
- **Time window:** _date, from HH:MM to HH:MM_ (fill in).
- **Accounts given to testers:** `user@secureshop.local` and `staff@secureshop.local`. Testers may register more.
- **Out of scope:** anything other than this site; denial of service; the `naive/` app.
- **Tools:** Burp Suite Community (Proxy, Repeater, Intruder), browser DevTools, Bandit, Semgrep, OWASP ZAP.

## 2. Summary

| Severity | Count | Fixed by Blue Team |
|---|---|---|
| Critical | | |
| High | | |
| Medium | | |
| Low / Info | | |

## 3. Test plan (one line per matrix row, tick what was tried)

| Area | What the Red Team tries | Who | Tried | Finding # |
|---|---|---|---|---|
| Login | brute force, user enumeration by message or timing, lockout bypass with case/space in email | Selim | ☐ | |
| 2FA | Lab 3.1 user swap, brute force, replay, skipping the step, disable 2FA with a stolen session | Selim | ☐ | |
| Risk score | log in outside hours, from a new IP, spoof `X-Forwarded-For` | Selim | ☐ | |
| SAML | tamper, replay, wrong audience, log in as `admin@secureshop.local`, IdP role `admin` | Selim | ☐ | |
| Catalogue | SQLi and XSS in `q` and `category`, hidden products by id | Lojain | ☐ | |
| Cart | negative, zero, decimal, huge quantity; product id of a deleted product | Lojain | ☐ | |
| Coupons | reuse, stacking (Lab 2.1), other user's NEWS- code, newsletter farming | Lojain | ☐ | |
| Checkout | price tamper, overspend, double submit / race, workflow skip (Lab 2.3) | Lojain | ☐ | |
| Register | long email (Lab 2.2), XSS in name, duplicate email with case change | Hossam | ☐ | |
| Orders/account | IDOR on `/orders/<id>`, changing another user's name | Hossam | ☐ | |
| Admin | customer and staff to `/admin/users`, `role=superadmin`, own role, negative credit, CSRF on admin forms | Hossam | ☐ | |
| Headers/scans | ZAP baseline, Bandit, Semgrep, CSP bypass | Hossam | ☐ | |

## 4. Findings

Copy this block once per finding. Severity: Critical (account takeover, admin, free money),
High (other users' data), Medium (needs a victim action or a rare condition), Low (hardening).

### Finding N: _short title_

| | |
|---|---|
| Tester | |
| Severity | |
| Matrix row | |
| Where | URL and parameter |

**What was tried:** one or two sentences.

**Request used:**
```
POST /... HTTP/1.1
Host: localhost:5000
...
```

**Result:** what the server answered (status, message). Screenshot: `evidence/redteam-N.png`.

**Blue Team fix:** who fixed it, the commit, and the retest result. If it is not a bug, say why.

## 5. Attacks that failed (the defense held)

List what was tried and blocked, with the request and the screenshot, because this is evidence too.

| # | Attack | Request | Response | Screenshot |
|---|---|---|---|---|
| | | | | |

## 6. Conclusion

Two or three sentences: overall state, the most serious finding, and what is left.
