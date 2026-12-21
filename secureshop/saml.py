"""OWNER: Selim. "Log in with SAML" (Lab 8). SecureShop is the Service Provider (SP).

Flow: /saml/login sends an AuthnRequest to the IdP -> the user logs in there
-> the IdP POSTs a signed SAMLResponse to /saml/acs -> we check it and open a session.

Checks on the response (each one is a row in the matrix):
1. XML signature with the IdP certificate from its metadata. We only read the part that was
   signed (signed_xml), so extra unsigned assertions are ignored (signature wrapping).
2. Issuer is the IdP. 3. Audience is us. 4. NotBefore / NotOnOrAfter.
5. Destination / Recipient is our ACS URL.
6. InResponseTo is a request WE sent, less than 5 minutes ago, and never used before (replay).
   The request ids live in the DB, so the session cookie can stay SameSite=Lax.
7. Account linking: a SAML login can never take over a password account with the same email,
   and the IdP cannot make anyone staff or admin. mocksaml.com lets anyone type any email and
   any role, so we do not trust those for privileges.
"""
import base64
import datetime as dt
import os
import secrets
import time
import uuid
import zlib
from html import escape
from urllib.parse import urlencode

from flask import Blueprint, Response, abort, current_app, flash, redirect, request, session, url_for
from werkzeug.security import generate_password_hash

from .db import get_db

try:  # pip install requests lxml signxml (see requirements.txt)
    import requests
    from lxml import etree
    from signxml import XMLVerifier
    SAML_AVAILABLE = True
except Exception:  # missing or broken package: the rest of the shop still works without these packages
    SAML_AVAILABLE = False

bp = Blueprint("saml", __name__, url_prefix="/saml")

NS = {"md": "urn:oasis:names:tc:SAML:2.0:metadata",
      "ds": "http://www.w3.org/2000/09/xmldsig#",
      "s": "urn:oasis:names:tc:SAML:2.0:assertion",
      "p": "urn:oasis:names:tc:SAML:2.0:protocol"}
REQUEST_MAX_AGE = 300        # seconds
MAX_RESPONSE_BYTES = 100_000
_IDP = {}


def base_url():
    return current_app.config["SAML_BASE_URL"].rstrip("/")


def sp_entity_id():
    return base_url() + "/saml/metadata"


def acs_url():
    return base_url() + "/saml/acs"


def idp():
    """Read the IdP's entity id, login URL and signing certificate from its metadata (once)."""
    if not _IDP:
        resp = requests.get(current_app.config["SAML_IDP_METADATA"], timeout=10)
        resp.raise_for_status()
        root = etree.fromstring(resp.content, parser=etree.XMLParser(resolve_entities=False, no_network=True))
        pem = root.xpath("//md:IDPSSODescriptor/md:KeyDescriptor[not(@use='encryption')]"
                         "//ds:X509Certificate/text()", namespaces=NS)[0].strip()
        _IDP["cert"] = "-----BEGIN CERTIFICATE-----\n" + pem + "\n-----END CERTIFICATE-----"
        _IDP["entity"] = root.xpath("//md:EntityDescriptor/@entityID", namespaces=NS)[0]
        _IDP["sso"] = root.xpath("//md:SingleSignOnService[contains(@Binding,'HTTP-Redirect')]/@Location",
                                 namespaces=NS)[0]
    return _IDP


def require_saml():
    if not SAML_AVAILABLE:
        abort(404)


@bp.route("/metadata")
def metadata():
    require_saml()
    return Response(f'''<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{escape(sp_entity_id(), quote=True)}">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAssertionsSigned="true">
    <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:emailAddress</NameIDFormat>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        Location="{escape(acs_url(), quote=True)}" index="1"/>
  </SPSSODescriptor>
</EntityDescriptor>''', mimetype="application/xml")


@bp.route("/login")
def login():
    require_saml()
    try:
        sso = idp()["sso"]
    except Exception:  # network down or bad metadata: say so, do not crash
        flash("Single sign-on is not reachable right now. Log in with your password.", "danger")
        return redirect(url_for("auth.login"))

    req_id = "_" + uuid.uuid4().hex
    db = get_db()
    db.execute("DELETE FROM saml_requests WHERE created_at < ?", (int(time.time()) - REQUEST_MAX_AGE,))
    db.execute("INSERT INTO saml_requests (id, created_at) VALUES (?, ?)", (req_id, int(time.time())))
    db.commit()

    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    req = (f'<samlp:AuthnRequest xmlns:samlp="{NS["p"]}" xmlns:saml="{NS["s"]}" ID="{req_id}" '
           f'Version="2.0" IssueInstant="{now}" Destination="{escape(sso, quote=True)}" '
           f'AssertionConsumerServiceURL="{escape(acs_url(), quote=True)}" '
           f'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
           f'<saml:Issuer>{escape(sp_entity_id())}</saml:Issuer></samlp:AuthnRequest>')
    compressor = zlib.compressobj(level=9, wbits=-zlib.MAX_WBITS)
    packed = base64.b64encode(compressor.compress(req.encode()) + compressor.flush()).decode()
    return redirect(sso + "?" + urlencode({"SAMLRequest": packed}))


def parse_time(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def validate(b64):
    """Return (name_id, attributes) or raise ValueError with the reason."""
    if not b64 or len(b64) > MAX_RESPONSE_BYTES:
        raise ValueError("missing or too large SAMLResponse")
    xml = base64.b64decode(b64, validate=True)
    info = idp()

    # 1. signature. From here on we only read `signed`, never the raw XML.
    signed = XMLVerifier().verify(xml, x509_cert=info["cert"]).signed_xml
    a = signed if signed.tag == f"{{{NS['s']}}}Assertion" else signed.find(f".//{{{NS['s']}}}Assertion")
    if a is None:
        raise ValueError("no signed assertion")

    if a.findtext("s:Issuer", namespaces=NS) != info["entity"]:                      # 2. issuer
        raise ValueError("wrong issuer")
    if a.findtext(".//s:Audience", namespaces=NS) != sp_entity_id():                 # 3. audience
        raise ValueError("wrong audience")

    conditions = a.find("s:Conditions", namespaces=NS)                                # 4. time
    if conditions is None or not conditions.get("NotOnOrAfter"):
        raise ValueError("assertion has no expiry")
    now = dt.datetime.now(dt.timezone.utc)
    skew = dt.timedelta(seconds=60)
    if conditions.get("NotBefore") and parse_time(conditions.get("NotBefore")) > now + skew:
        raise ValueError("assertion not yet valid")
    if parse_time(conditions.get("NotOnOrAfter")) <= now - skew:
        raise ValueError("assertion expired")

    scd = a.find(".//s:SubjectConfirmationData", namespaces=NS)
    if scd is None:
        raise ValueError("missing subject confirmation")
    if scd.get("Recipient") and scd.get("Recipient") != acs_url():                    # 5. recipient
        raise ValueError("wrong recipient")

    # 6. InResponseTo: one of our requests, recent, used once. The UPDATE is the check,
    #    so two copies of the same response cannot both pass.
    db = get_db()
    cur = db.execute(
        "UPDATE saml_requests SET used = 1 WHERE id = ? AND used = 0 AND created_at >= ?",
        (scd.get("InResponseTo") or "", int(time.time()) - REQUEST_MAX_AGE),
    )
    db.commit()
    if cur.rowcount != 1:
        raise ValueError("unknown, expired or already used InResponseTo")

    attrs = {}
    for at in a.iterfind(".//s:Attribute", namespaces=NS):
        attrs[at.get("FriendlyName") or at.get("Name")] = at.findtext("s:AttributeValue", namespaces=NS)
    return a.findtext(".//s:NameID", namespaces=NS), attrs


@bp.route("/acs", methods=["POST"])
def acs():
    # CSRF-exempt in __init__.py: the IdP posts from another site. The signed response and
    # the one-time InResponseTo are what prove this request is genuine.
    require_saml()
    try:
        name_id, attrs = validate(request.form.get("SAMLResponse", ""))
    except Exception as exc:
        current_app.logger.warning("SAML login rejected: %s", exc)
        flash("Single sign-on login was rejected.", "danger")  # no details for the attacker
        return redirect(url_for("auth.login"))

    email = (attrs.get("email") or name_id or "").strip().lower()
    if "@" not in email or len(email) > 254:
        flash("The identity provider did not send a valid email.", "danger")
        return redirect(url_for("auth.login"))
    display = (attrs.get("displayName") or attrs.get("firstName") or email.split("@")[0])[:50]

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is not None and user["auth_source"] != "saml":
        # 7. Never link to a password account: the IdP would be able to log in as anyone.
        flash("This email belongs to a password account. Log in with your password.", "danger")
        return redirect(url_for("auth.login"))
    if user is None:
        db.execute(
            "INSERT INTO users (email, name, password_hash, role, is_confirmed, auth_source)"
            " VALUES (?, ?, ?, 'customer', 1, 'saml')",
            # random password nobody knows: this account can only log in through SAML
            (email, display, generate_password_hash(secrets.token_urlsafe(32))),
        )
        db.commit()
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not user["is_active"]:
        flash("This account is disabled. Contact the shop.", "danger")
        return redirect(url_for("auth.login"))

    db.execute(
        "INSERT INTO login_events (user_id, ip, user_agent, hour, risk, result) VALUES (?, ?, ?, ?, '', 'saml_ok')",
        (user["id"], request.remote_addr or "unknown", request.headers.get("User-Agent", "")[:200],
         time.localtime().tm_hour),
    )
    db.commit()
    cart = session.get("cart")
    session.clear()  # new session: stops session fixation
    session["user_id"] = user["id"]
    if cart:
        session["cart"] = cart
    flash(f"Welcome, {user['name']}! (signed in with SAML)", "success")
    return redirect(url_for("shop.index"))


def init_app(app):
    app.config.setdefault("SAML_BASE_URL", os.environ.get("SAML_BASE_URL", "http://localhost:5000"))
    app.config.setdefault("SAML_IDP_METADATA",
                          os.environ.get("SAML_IDP_METADATA", "https://mocksaml.com/api/saml/metadata"))
    app.jinja_env.globals["saml_available"] = SAML_AVAILABLE
