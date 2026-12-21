from werkzeug.security import generate_password_hash

# Test accounts (also listed in README). Change before any real deployment.
USERS = [
    ("admin@secureshop.local", "Admin", "Admin#2026pass", "admin", 0),
    ("staff@secureshop.local", "Staff Member", "Staff#2026pass", "staff", 0),
    ("user@secureshop.local", "Test User", "User#2026pass", "customer", 50000),
]

PRODUCTS = [
    ("USB Keyboard", "Mechanical keyboard, blue switches", "Accessories", 45000, 10),
    ("Wireless Mouse", "2.4 GHz mouse with USB receiver", "Accessories", 25000, 25),
    ("Laptop Stand", "Aluminium stand, adjustable height", "Accessories", 60000, 5),
    ("Python Crash Course", "Beginner book on Python", "Books", 80000, 8),
    ("Web Security Handbook", "Intro to web app security", "Books", 95000, 3),
]


def seed(db):
    for email, name, pw, role, credit in USERS:
        db.execute(
            "INSERT INTO users (email, name, password_hash, role, is_confirmed, store_credit)"
            " VALUES (?, ?, ?, ?, 1, ?)",
            (email, name, generate_password_hash(pw), role, credit),
        )
    db.executemany(
        "INSERT INTO products (name, description, category, price, stock) VALUES (?, ?, ?, ?, ?)",
        PRODUCTS,
    )
    db.execute("INSERT INTO coupons (code, percent_off, max_uses) VALUES ('WELCOME10', 10, 100)")
    db.commit()
