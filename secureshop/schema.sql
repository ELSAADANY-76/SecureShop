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
    is_admin      INTEGER NOT NULL DEFAULT 0,
    is_confirmed  INTEGER NOT NULL DEFAULT 0,
    confirm_token TEXT,
    store_credit  INTEGER NOT NULL DEFAULT 0 CHECK (store_credit >= 0), -- in piasters/cents
    failed_logins INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE products (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    description TEXT NOT NULL,
    category    TEXT NOT NULL,
    price       INTEGER NOT NULL CHECK (price > 0),  -- in piasters/cents
    stock       INTEGER NOT NULL CHECK (stock >= 0)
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
