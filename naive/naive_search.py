"""DELIBERATELY VULNERABLE demo app. For the Phase 1 before/after demo ONLY.

It is a separate tiny app on port 5001. It is never imported by the real site.
It builds SQL by gluing the user's text into the query string (the bug), so
SQL injection works here. The real site (shop.py) uses ? placeholders, so the
same input does nothing there.

Run from the folder that has run.py:   python naive\\naive_search.py
"""
import os
import sqlite3

from flask import Flask, request

app = Flask(__name__)
DB = os.path.join(os.path.dirname(__file__), "..", "instance", "secureshop.db")


@app.route("/")
def search():
    q = request.args.get("q", "")
    sql = "SELECT name, price FROM products WHERE name LIKE '%" + q + "%'"  # VULNERABLE
    db = sqlite3.connect(DB)
    try:
        rows = db.execute(sql).fetchall()
    except sqlite3.Error as e:
        return f"<p>SQL error: {e}</p><pre>{sql}</pre>"
    finally:
        db.close()
    out = "".join(f"<li>{r[0]} - {r[1]}</li>" for r in rows)
    return f"<h1>NAIVE search (vulnerable)</h1><pre>{sql}</pre><ul>{out}</ul>"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
