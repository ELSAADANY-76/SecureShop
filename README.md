# SecureShop

CET431 Software Security project, Fall 2026.

## Setup

```
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS / Linux
pip install -r requirements.txt
flask --app run init-db
python run.py
```

Open http://127.0.0.1:5000

## Test accounts

| Role  | Email                  | Password       |
|-------|------------------------|----------------|
| Admin | admin@secureshop.local | Admin#2026pass |
| User  | user@secureshop.local  | User#2026pass  |

## Who owns what

| Member  | Team | Files |
|---------|------|-------|
| Selim   | Red  | skeleton, `__init__.py`, `db.py`, `schema.sql`, `security.py`, README |
| Lojain  | Red  | `docs/threat-model.md`, `docs/design.md` |
| Hossam  | Red  | `docs/security-matrix.md`, `naive` branch |
| Patrick | Blue | `auth.py`, `account.py` |
| Danial  | Blue | `shop.py` (catalogue, cart, coupons, newsletter) |
| Menna   | Blue | `orders.py`, `admin.py` |

## Libraries used

Flask, Flask-WTF (CSRF), Werkzeug (password hashing), Bootstrap 5 (CSS).
