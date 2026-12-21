DROP TABLE IF EXISTS saml_requests;
DROP TABLE IF EXISTS login_events;
DROP TABLE IF EXISTS order_items;
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS coupon_uses;
DROP TABLE IF EXISTS coupons;
DROP TABLE IF EXISTS newsletter;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT UNIQUE NOT NULL,
    name          TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    -- RBAC (Lab 7): the role decides the permissions, see ROLE_PERMISSIONS in security.py
    role          TEXT NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'staff', 'admin')),
    is_active     INTEGER NOT NULL DEFAULT 1,   -- admin can disable an account
    auth_source   TEXT NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local', 'saml')),
    is_confirmed  INTEGER NOT NULL DEFAULT 0,
    confirm_token TEXT,
    store_credit  INTEGER NOT NULL DEFAULT 0 CHECK (store_credit >= 0), -- in piasters/cents
    failed_logins INTEGER NOT NULL DEFAULT 0,
    -- TOTP 2FA (Labs 3 and 5)
    totp_secret     TEXT,
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    totp_last_step  INTEGER NOT NULL DEFAULT 0,  -- a code can be used only once (no replay)
    mfa_failed      INTEGER NOT NULL DEFAULT 0,  -- wrong 2FA codes, kept in the DB, not the cookie
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE products (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    description TEXT NOT NULL,
    category    TEXT NOT NULL,
    price       INTEGER NOT NULL CHECK (price > 0),  -- in piasters/cents
    stock       INTEGER NOT NULL CHECK (stock >= 0),
    is_active   INTEGER NOT NULL DEFAULT 1  -- "deleted" products are hidden, old orders keep them
);

CREATE TABLE coupons (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    code          TEXT UNIQUE NOT NULL,
    percent_off   INTEGER NOT NULL CHECK (percent_off BETWEEN 1 AND 100),
    max_uses      INTEGER NOT NULL DEFAULT 1,
    active        INTEGER NOT NULL DEFAULT 1,
    owner_user_id INTEGER REFERENCES users(id)  -- set for newsletter coupons
);

CREATE TABLE coupon_uses (
    coupon_id INTEGER NOT NULL REFERENCES coupons(id),
    user_id   INTEGER NOT NULL REFERENCES users(id),
    order_id  INTEGER NOT NULL,
    PRIMARY KEY (coupon_id, user_id)  -- one use per user per coupon
);

CREATE TABLE newsletter (
    email TEXT PRIMARY KEY
);

CREATE TABLE orders (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    total      INTEGER NOT NULL CHECK (total >= 0),
    coupon_id  INTEGER REFERENCES coupons(id),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE order_items (
    order_id   INTEGER NOT NULL REFERENCES orders(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity   INTEGER NOT NULL CHECK (quantity > 0),
    unit_price INTEGER NOT NULL
);

-- Anomaly detection (Labs 4 and 5): one row per login attempt that passed the password.
CREATE TABLE login_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    ip         TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    hour       INTEGER NOT NULL,          -- local hour 0-23
    risk       TEXT NOT NULL,             -- reasons, e.g. "outside 08-22; new IP"; empty = normal
    result     TEXT NOT NULL,             -- ok / mfa_required / mfa_ok / mfa_failed
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- SAML (Lab 8): every AuthnRequest we send, so the answer must match one of them, once.
CREATE TABLE saml_requests (
    id         TEXT PRIMARY KEY,          -- the AuthnRequest ID, comes back as InResponseTo
    created_at INTEGER NOT NULL,          -- unix time
    used       INTEGER NOT NULL DEFAULT 0
);
