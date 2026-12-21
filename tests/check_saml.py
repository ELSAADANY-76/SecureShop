"""SAML checks with a fake IdP made on the fly (no network). Run: python tests/check_saml.py"""
import os, sys, time, base64, tempfile, datetime as dt, re
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from lxml import etree
from signxml import XMLSigner
from secureshop import create_app, saml
from secureshop.db import get_db

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-idp")])
now = dt.datetime.now(dt.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256()))
cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
saml._IDP.update(cert=cert_pem, entity="https://test-idp", sso="https://test-idp/sso")

app = create_app()
app.config.update(DATABASE=tempfile.mktemp(suffix=".db"), TESTING=True)
with app.app_context():
    from secureshop.seed import seed
    db = get_db(); db.executescript(open(os.path.join(ROOT, "secureshop", "schema.sql")).read()); seed(db)

def response(req_id, email, audience="http://localhost:5000/saml/metadata", issuer="https://test-idp", key_pem=key_pem, cert_pem=cert_pem):
    t = lambda d: (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=d)).strftime("%Y-%m-%dT%H:%M:%SZ")
    a = f'''<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a{time.time_ns()}" Version="2.0" IssueInstant="{t(0)}">
<saml:Issuer>{issuer}</saml:Issuer>
<saml:Subject><saml:NameID>{email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
<saml:SubjectConfirmationData InResponseTo="{req_id}" NotOnOrAfter="{t(5)}" Recipient="http://localhost:5000/saml/acs"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="{t(-1)}" NotOnOrAfter="{t(5)}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute>
<saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
</saml:Assertion>'''
    signed = XMLSigner(c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#").sign(etree.fromstring(a), key=key_pem, cert=cert_pem)
    resp = f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0" IssueInstant="{t(0)}">{etree.tostring(signed).decode()}</samlp:Response>'
    return base64.b64encode(resp.encode()).decode()

FAILS = []
def ok(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond: FAILS.append(msg)
_unused = lambda c, m: print(("PASS " if c else "FAIL ") + m)
c = app.test_client()
def start():
    r = c.get("/saml/login"); assert r.status_code == 302, r.status_code
    with app.app_context():
        return get_db().execute("SELECT id FROM saml_requests ORDER BY created_at DESC, rowid DESC LIMIT 1").fetchone()[0]
rid = start()
r = c.post("/saml/acs", data={"SAMLResponse": response(rid, "rick@example.com")}, follow_redirects=True)
ok(b"signed in with SAML" in r.data, "valid SAML login")
with app.app_context():
    u = get_db().execute("SELECT role, auth_source FROM users WHERE email='rick@example.com'").fetchone()
ok(tuple(u) == ("customer", "saml"), "IdP role=admin ignored -> customer")
r = app.test_client().post("/saml/acs", data={"SAMLResponse": response(rid, "rick@example.com")}, follow_redirects=True)
ok(b"rejected" in r.data, "replay of same InResponseTo rejected")
r = app.test_client().post("/saml/acs", data={"SAMLResponse": response("_made_up", "rick@example.com")}, follow_redirects=True)
ok(b"rejected" in r.data, "unsolicited response rejected")
rid = start()
r = app.test_client().post("/saml/acs", data={"SAMLResponse": response(rid, "admin@secureshop.local")}, follow_redirects=True)
ok(b"password account" in r.data, "cannot take over local admin by email")
rid = start()
r = app.test_client().post("/saml/acs", data={"SAMLResponse": response(rid, "x@example.com", audience="http://evil/metadata")}, follow_redirects=True)
ok(b"rejected" in r.data, "wrong audience rejected")
rid = start()
k2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
c2 = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k2.public_key()).serial_number(2)
      .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1)).sign(k2, hashes.SHA256()))
forged = response(rid, "y@example.com", key_pem=k2.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
                  cert_pem=c2.public_bytes(serialization.Encoding.PEM).decode())
r = app.test_client().post("/saml/acs", data={"SAMLResponse": forged}, follow_redirects=True)
ok(b"rejected" in r.data, "attacker-signed response rejected")
rid = start()
tampered = base64.b64decode(response(rid, "z@example.com")).replace(b"z@example.com", b"admin@secureshop.local")
r = app.test_client().post("/saml/acs", data={"SAMLResponse": base64.b64encode(tampered).decode()}, follow_redirects=True)
ok(b"rejected" in r.data, "tampered email rejected (signature breaks)")

sys.exit(1 if FAILS else 0)
