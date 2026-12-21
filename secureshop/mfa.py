"""OWNER: Patrick. TOTP codes (Labs 3 and 5) and the risky-login score (Labs 4 and 5).

TOTP is RFC 6238: HMAC-SHA1 of the 30-second time step, cut to 6 digits.
It is written with the standard library only so every line can be explained.
Any authenticator app (Google Authenticator, Microsoft Authenticator) gives the same codes.
"""
import base64
import hashlib
import hmac
import os
import secrets
import statistics
import struct
import time
from datetime import datetime
from urllib.parse import quote

STEP = 30         # seconds per code
DIGITS = 6
WINDOW = 1        # accept the code before and after too, for clock drift
MAX_MFA_FAILS = 5

# Lab 5: login is normal between these local hours, [08:00, 22:00).
ALLOWED_HOURS = (int(os.environ.get("LOGIN_HOUR_START", 8)), int(os.environ.get("LOGIN_HOUR_END", 22)))
# Lab 4: average z-score above this is an anomaly.
Z_THRESHOLD = 3.0
MIN_HISTORY = 5   # Lab 4 enrolled 5 samples before scoring


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")  # 160 bits


def code_at(secret, step):
    key = base64.b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** DIGITS).zfill(DIGITS)


def verify(secret, code, last_step):
    """Return the matching time step, or None. A step at or before last_step is a replay."""
    code = (code or "").strip()
    if len(code) != DIGITS or not code.isdigit():
        return None
    now = int(time.time()) // STEP
    for step in range(now - WINDOW, now + WINDOW + 1):
        if step > last_step and hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def provisioning_uri(secret, email):
    label = quote(f"SecureShop:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer=SecureShop&digits={DIGITS}&period={STEP}"


def qr_svg_data_uri(text):
    """QR code as a data: URI, or None when the qrcode package is not installed."""
    try:
        import qrcode
        import qrcode.image.svg
    except ImportError:
        return None
    img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathImage)
    return "data:image/svg+xml;base64," + base64.b64encode(img.to_string()).decode("ascii")


def login_risk(db, user_id, ip, hour=None):
    """Lab 4 + Lab 5 checks on a login that already passed the password.

    Returns a list of reasons. An empty list means the login looks normal.
    """
    hour = datetime.now().hour if hour is None else hour
    reasons = []

    # Lab 5, time: outside the allowed local hours
    start, end = ALLOWED_HOURS
    if not start <= hour < end:
        reasons.append(f"login at {hour:02d}:00, outside {start:02d}-{end:02d}")

    history = db.execute(
        "SELECT hour, ip FROM login_events WHERE user_id = ? AND result IN ('ok', 'mfa_ok')"
        " ORDER BY id DESC LIMIT 50",
        (user_id,),
    ).fetchall()

    # Lab 4, behaviour: how far is this hour from the user's usual hours (z-score)?
    if len(history) >= MIN_HISTORY:
        hours = [row["hour"] for row in history]
        mean = statistics.mean(hours)
        std = max(statistics.pstdev(hours), 1.0)  # floor: a user who always logs in at 10 is not std 0
        z = abs(hour - mean) / std
        if z > Z_THRESHOLD:
            reasons.append(f"unusual hour (z-score {z:.1f} > {Z_THRESHOLD})")

    # Lab 5, location: we cannot geolocate on a local network, so a new IP address is the signal.
    if history and ip not in {row["ip"] for row in history}:
        reasons.append("new IP address")

    return reasons
