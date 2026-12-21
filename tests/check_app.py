"""Security checks for the whole app, with Flask's test client. Run: python tests/check_app.py"""
import os, re, sys, time, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from secureshop import create_app, mfa, saml
from secureshop.db import get_db
app = create_app()
app.config.update(DATABASE=tempfile.mktemp(suffix=".db"), WTF_CSRF_ENABLED=False, TESTING=True)
with app.app_context():
    from secureshop.seed import seed
    db = get_db(); db.executescript(open(os.path.join(ROOT, "secureshop", "schema.sql")).read()); seed(db)

def login(c, email, pw, ip="127.0.0.1"):
    return c.post("/auth/login", data={"email": email, "password": pw}, environ_base={"REMOTE_ADDR": ip})

FAILS = []
def ok(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond: FAILS.append(msg)
_unused = lambda cond, msg: print(("PASS " if cond else "FAIL ") + msg)
c = app.test_client()
r = login(c, "user@secureshop.local", "User#2026pass"); ok(r.status_code == 302, "user login")
r = c.get("/"); ok(r.status_code == 200 and "Content-Security-Policy" in r.headers, "home + CSP")
ok(c.get("/admin/").status_code == 403, "customer -> admin 403")
ok(c.get("/admin/users").status_code == 403, "customer -> users 403")
r = c.get("/auth/2fa/setup"); ok(r.status_code == 200 and b"data:image/svg+xml" in r.data, "2fa setup page with QR")
with app.app_context():
    sec = get_db().execute("SELECT totp_secret FROM users WHERE email='user@secureshop.local'").fetchone()[0]
step = int(time.time()) // 30
r = c.post("/auth/2fa/setup", data={"action": "enable", "code": "000000"}, follow_redirects=True); ok(b"not right" in r.data, "wrong setup code rejected")
r = c.post("/auth/2fa/setup", data={"action": "enable", "code": mfa.code_at(sec, step)}, follow_redirects=True); ok(b"2FA is" in r.data or b"Two-factor authentication is on" in r.data, "2fa enabled")
c.post("/auth/logout")
c2 = app.test_client()
r = login(c2, "user@secureshop.local", "User#2026pass"); ok("/auth/2fa" in r.headers.get("Location", ""), "password ok -> 2fa page")
ok(c2.get("/account/").status_code == 302, "not logged in before 2fa (cannot skip step)")
r = c2.post("/auth/2fa", data={"code": mfa.code_at(sec, step)}); ok(b"Wrong code" in r.data, "replayed code rejected")
for i in range(3):  # the replay above was wrong code number 1
    r = c2.post("/auth/2fa", data={"code": "123456"})
ok(b"Tries left: 1" in r.data, "wrong-code counter kept in the DB")
r = c2.post("/auth/2fa", data={"code": "123456"}, follow_redirects=True); ok(b"locked" in r.data, "5 wrong codes lock account")
r = login(c2, "user@secureshop.local", "User#2026pass"); ok(b"locked" in r.data, "locked after mfa brute force")
# admin
a = app.test_client()
r = login(a, "admin@secureshop.local", "Admin#2026pass"); ok(r.status_code == 302, "admin login (no 2fa yet)")
r = a.get("/admin/users"); ok("/auth/2fa/setup" in r.headers.get("Location", ""), "admin forced to set up 2fa")
a.get("/auth/2fa/setup")
with app.app_context():
    asec = get_db().execute("SELECT totp_secret FROM users WHERE email='admin@secureshop.local'").fetchone()[0]
a.post("/auth/2fa/setup", data={"action": "enable", "code": mfa.code_at(asec, int(time.time())//30)})
r = a.get("/admin/users"); ok(r.status_code == 200 and b"user@secureshop.local" in r.data, "admin users page")
a.post("/admin/users/3/unlock"); 
r = a.post("/admin/users/3/credit", data={"amount": "100000"}, follow_redirects=True); ok(b"Store credit updated" in r.data, "add credit")
r = a.post("/admin/users/3/credit", data={"amount": "-99999999"}, follow_redirects=True); ok(b"at most" in r.data or b"below 0" in r.data, "negative credit refused")
r = a.post("/admin/users/1/role", data={"role": "customer"}, follow_redirects=True); ok(b"own role" in r.data, "cannot change own role")
r = a.post("/admin/users/3/role", data={"role": "superadmin"}, follow_redirects=True); ok(b"Unknown role" in r.data, "role allow-list")
r = a.post("/admin/products/1/edit", data={"name":"USB Keyboard","description":"x","category":"Accessories","price":"40000","stock":"10"}, follow_redirects=True); ok(b"Product saved" in r.data, "edit product")
r = a.post("/admin/products/2/delete", follow_redirects=True); ok(b"removed" in r.data, "delete product")
ok(c.get("/product/2").status_code == 404, "deleted product hidden")
r = a.get("/admin/security-log"); ok(b"mfa_failed" in r.data, "security log shows events")
# staff
s = app.test_client(); login(s, "staff@secureshop.local", "Staff#2026pass")
ok(s.get("/admin/users").status_code == 403, "staff cannot manage users")
ok("/auth/2fa/setup" in s.get("/admin/products").headers.get("Location", ""), "staff needs 2fa for products")
# risky login: new IP
u = app.test_client()
r = login(u, "staff@secureshop.local", "Staff#2026pass", ip="10.9.9.9"); ok(b"unusual" in r.data and b"new IP" in r.data, "new IP without 2fa blocked")
# disabled account kicked out
a.post("/admin/users/2/active")
ok(s.get("/account/").status_code == 302, "disabled account logged out on next request")
# lab 2.2 long email
r = app.test_client().post("/auth/register", data={"email": "a"*300+"@x.com", "name": "x", "password": "longpassword"}); ok(b"max 254" in r.data, "long email rejected")
# checkout end to end
u2 = app.test_client(); a.post("/admin/users/3/unlock"); 
with app.app_context():
    get_db().execute("UPDATE users SET totp_enabled=0 WHERE id=3"); get_db().commit()
login(u2, "user@secureshop.local", "User#2026pass")
u2.post("/cart/add", data={"product_id": "1", "quantity": "1"})
r = u2.post("/orders/checkout", data={"coupon": ""}); ok(r.status_code == 302 and "/orders/" in r.headers["Location"], "checkout works")
ok(u2.get("/saml/metadata").status_code == 200 or not saml.SAML_AVAILABLE, "saml metadata")

# CSRF still on
app.config["WTF_CSRF_ENABLED"] = True
ok(app.test_client().post("/auth/login", data={"email":"x","password":"y"}).status_code == 400, "CSRF enforced")

sys.exit(1 if FAILS else 0)
