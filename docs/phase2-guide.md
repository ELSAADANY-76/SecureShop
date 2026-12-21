# SecureShop Phase 2: el leila di (guide)

Kol el code gahez w mat-test (32 + 8 checks PASS). Fadel 4 7agat: **commits men el 6**, **screenshots**, **ZAP**, **Red Team**.
Kol el commands PowerShell fe VS Code, gowa el folder elly feeh `run.py`.

---

## 1. Hat el files (laptop wa7da bas, Selim)

```powershell
git pull
```
Fok `phase2-files.zip` (men el project files) **gowa el folder elly feeh run.py**, w e5tar *Replace all*.
Ba3d keda:
```powershell
python -m pip install -r requirements.txt
flask --app run init-db          # el schema et8ayar, lazem DB gedida
python run.py
```
Efta7 **http://localhost:5000** (localhost mesh 127.0.0.1, 3ashan SAML).
Test sare3: `python tests/check_app.py` w `python tests/check_saml.py` → kolo PASS.

> Lw `pip install` 3amal error fe `lxml` aw `signxml`: el site byeshta8al 3ady men gherhom, bas zorar SAML mesh hayeban.

---

## 2. Commits: kol wa7ed y3ml commit el goz2 bta3o (**shart fel spec**)

Kol wa7ed y2ood 3al laptop **bnafso** w yekteb esmo w el email bta3 el GitHub account bta3o
(nafs el email elly fe GitHub > Settings > Emails, 3ashan el commit yetsheb 3ala account-o).
Bel tarteeb da (kol wa7ed `git add` el files bta3to bas):

```powershell
# 1) Selim
git add secureshop/__init__.py secureshop/security.py secureshop/saml.py secureshop/schema.sql secureshop/seed.py secureshop/static run.py requirements.txt README.md secureshop/templates/base.html
git -c user.name="Selim" -c user.email="SELIM_GITHUB_EMAIL" commit -m "RBAC permission map, SAML login, CSP headers, schema for 2FA and login events"

# 2) Patrick
git add secureshop/auth.py secureshop/mfa.py secureshop/account.py secureshop/templates/auth secureshop/templates/account
git -c user.name="Patrick" -c user.email="PATRICK_GITHUB_EMAIL" commit -m "TOTP 2FA, risky-login check, recent sign-ins"

# 3) Danial
git add secureshop/shop.py secureshop/templates/shop
git -c user.name="Danial" -c user.email="DANIAL_GITHUB_EMAIL" commit -m "Hide deleted products, no inline styles for CSP"

# 4) Menna
git add secureshop/orders.py secureshop/admin.py secureshop/templates/admin docs/attack-evidence-report.md
git -c user.name="Menna" -c user.email="MENNA_GITHUB_EMAIL" commit -m "Admin: roles, credit, disable users, reset 2FA, edit/delete products, security log"

# 5) Lojain
git add docs/security-design-report.md
git -c user.name="Lojain" -c user.email="LOJAIN_GITHUB_EMAIL" commit -m "Security Design Report"

# 6) Hossam
git add docs/security-matrix.md docs/red-team-report.md security-scans tests
git -c user.name="Hossam" -c user.email="HOSSAM_GITHUB_EMAIL" commit -m "Matrix for Labs 2-9, red team plan, scans and security checks"

git status      # lazem yeb2a fady
git push
```

Lw 7ad mesh mawgood: ye3ml el commit bta3o men el GitHub website (upload files 3al `main`) men account-o.
**Kol wa7ed lazem yefham el file bta3o line by line**. El Q&A by2ool "every member must explain their own part".

---

## 3. Screenshots (Menna + Blue, ~1 sa3a)

Efta7 `docs/attack-evidence-report.md`. Kol row feeh ☐ = screenshot na2sa.
Kol test meshroo7 b el steps fel nos el tany men el file. Save fe `docs/evidence/` b nafs el esm elly fel table.
Ba3d kol screenshot 7ot ✅ makan ☐.

Aham 5 lel demo: `2fa-bruteforce.png`, `2fa-skip.png`, `anomaly-blocked.png`, `rbac-staff-403.png`, `saml-takeover.png`.

---

## 4. ZAP (Hossam, me7tag Docker Desktop)

El site shaghal, w fe terminal tany:
```powershell
docker run --rm -v ${PWD}/security-scans:/zap/wrk -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:5000 -r zap-report.html
```
`security-scans/zap-report.html` hayetla3. Screenshot lel summary, w ekteb el warnings elly fadla fel table fe a5er el attack evidence report.
Lw Docker mesh mawgood: ekteb keda fel report w e3tamed 3ala Bandit + Semgrep (gahzeen).

---

## 5. Red Team (Selim, Lojain, Hossam, sa3a wa7da)

`docs/red-team-report.md` feeh test plan: kol wa7ed leeh rows.
- Kol attack: Burp Repeater → screenshot → ekteb el request w el result.
- Lw 7aga eshta8alet (finding): ekteb "Finding N" w el Blue member yesla7ha w y3ml commit.
- Lw ma eshta8aletsh: 7otaha f section 5 ("Attacks that failed"). Dah kaman evidence.

---

## 6. Demo (10–15 min) – mein yeshra7 eh

| Min | Mein | Eh |
|---|---|---|
| 0–1 | Selim | El site, el architecture (README), el roles |
| 1–3 | Danial | Catalogue, search, cart. SQLi + XSS fel search bayzeen. Quantity -5 rejected |
| 3–5 | Menna | Checkout b credit + coupon, coupon reuse rejected, order IDOR → 404 |
| 5–8 | Patrick | Turn on 2FA b el phone, login b code, 5 wrong codes → locked, risky login blocked |
| 8–10 | Menna | Admin: staff → /admin/users = 403, add credit, role allow-list, security log |
| 10–12 | Selim | SAML login b mocksaml, w login as admin@secureshop.local → rejected |
| 12–14 | Hossam + Lojain | Matrix, Bandit/Semgrep (naive flagged, ours clean), red team findings |

**Abl el demo:** `flask --app run init-db`, e3ml 2FA setup lel admin men abl, w gareb mocksaml mara (me7tag internet).

---

## 7. As2ela mo7tamala fel Q&A (gaweb b dah)

- *Leh el 2FA bta3kom mesh zay Lab 3.1?* El user elly mestani el code fel signed session, mesh cookie zay `verify=carlos`. Law 3adelto el signature betboz. W el wrong codes bet-et3ed fel DB.
- *El z-score bye7seb eh?* `|sa3et el login − el average| / std` men a5er 50 login. Akbar men 3 = anomaly (zay Lab 4).
- *Leh SAML user mayeb2ash admin?* mocksaml beysma7 le ay 7ad yekteb ay email w ay role, fa e7na mesh bnsada2 el role.
- *Leh SameSite=Lax mesh None zay el lab?* El InResponseTo ids mt5azna fel DB, mesh fel session, fa mesh me7tagin el cookie fel POST elly gai men el IdP.
- *Eh el fara2 ben RBAC w ABAC 3andoko?* RBAC = el role → permissions (`ROLE_PERMISSIONS`). ABAC = attributes zay `is_active` w `totp_enabled` bet-et-check kol request.
