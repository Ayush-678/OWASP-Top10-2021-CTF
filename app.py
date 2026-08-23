"""
OWASP Top 10 (2021) CTF
------------------------
A single-file, intentionally vulnerable Flask application for teaching the
OWASP Top 10. Each challenge (A01-A10) contains ONE deliberately introduced
flaw and yields ONE flag. Do NOT deploy this on a public network -- run it
in an isolated VM / container / lab network only.

Run:
    pip install -r requirements.txt
    python app.py
Then browse to http://127.0.0.1:5000/
"""

import base64
import hashlib
import os
import pickle
import sqlite3
import subprocess
from functools import wraps

import requests
from flask import (Flask, g, redirect, render_template_string, request,
                    session, url_for)

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "ctf.db")
LOG_PATH = os.path.join(APP_DIR, "static", "logs.txt")
BACKUP_PATH = os.path.join(APP_DIR, "static", "app.py.bak")
FLAG_A08_PATH = os.path.join(APP_DIR, "flag_a08.txt")

app = Flask(__name__)
app.secret_key = "dev-secret-key-change-me"  # fine for a lab CTF

# ---------------------------------------------------------------------------
# Flags
# ---------------------------------------------------------------------------
FLAGS = {
    "a01": "FLAG{a01_br0k3n_4cc3ss_c0ntr0l_1dor}",
    "a02": "FLAG{a02_crypt0_f41lures_w34k_3nc0d1ng}",
    "a03": "FLAG{a03_1njection_sql1_4uth_byp4ss}",
    "a04": "FLAG{a04_1nsecure_des1gn_neg4tive_pr1ce}",
    "a05": "FLAG{a05_sec_m1sc0nfig_exp0sed_backup}",
    "a06": "FLAG{a06_vuln_c0mp0nents_kn0wn_cve}",
    "a07": "FLAG{a07_auth_f41lure_n0_rate_l1mit}",
    "a08": "FLAG{a08_1nsecure_des3rial1zat1on_rce}",
    "a09": "FLAG{a09_l0gging_m0nit0ring_f4ilure}",
    "a10": "FLAG{a10_ssrf_internal_metadata}",
}

CHALLENGES = [
    ("a01", "A01: Broken Access Control", "Log in as alice and find a way to read bob's private account data.", "/a01/login"),
    ("a02", "A02: Cryptographic Failures", "A 'secure vault' page protects a secret with weak, reversible encoding.", "/a02"),
    ("a03", "A03: Injection", "The login form builds SQL by string concatenation. Log in as admin without the password.", "/a03/login"),
    ("a04", "A04: Insecure Design", "The shop trusts the client for quantity. Business logic can be abused.", "/a04/shop"),
    ("a05", "A05: Security Misconfiguration", "A backup file was left reachable on the web server.", "/a05"),
    ("a06", "A06: Vulnerable & Outdated Components", "Identify the outdated component and its public CVE.", "/a06"),
    ("a07", "A07: Identification & Authentication Failures", "No rate limiting or lockout on the admin login.", "/a07/login"),
    ("a08", "A08: Software & Data Integrity Failures", "The server unpickles attacker-supplied data. That's remote code execution.", "/a08"),
    ("a09", "A09: Security Logging & Monitoring Failures", "A sensitive operational log was left publicly accessible.", "/a09"),
    ("a10", "A10: Server-Side Request Forgery", "A 'URL preview' feature will fetch any URL you give it -- including internal ones.", "/a10"),
]

# ---------------------------------------------------------------------------
# DB setup
# ---------------------------------------------------------------------------
def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()

    # A01: users with account data, keyed by id. alice is the "logged in" user.
    cur.execute("""CREATE TABLE a01_users (
        id INTEGER PRIMARY KEY, username TEXT, password TEXT,
        email TEXT, private_note TEXT)""")
    cur.execute("INSERT INTO a01_users VALUES (1,'alice','alice123','alice@example.com','Nothing secret here.')")
    cur.execute(f"INSERT INTO a01_users VALUES (2,'bob','bobpass','bob@example.com','My flag: {FLAGS['a01']}')")

    # A03: injectable login table
    cur.execute("""CREATE TABLE a03_users (
        id INTEGER PRIMARY KEY, username TEXT, password TEXT, flag TEXT)""")
    cur.execute(f"INSERT INTO a03_users VALUES (1,'admin','S0m3_L0ng_R4nd0m_P4ssw0rd!','{FLAGS['a03']}')")

    # A07: weak-password admin account, no lockout enforced anywhere
    cur.execute("""CREATE TABLE a07_users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)""")
    cur.execute("INSERT INTO a07_users VALUES (1,'admin','admin123')")

    con.commit()
    con.close()


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()

# ---------------------------------------------------------------------------
# Shared layout
# ---------------------------------------------------------------------------
LAYOUT = """
<!doctype html><html><head><meta charset="utf-8">
<title>{{ title or "OWASP Top 10 CTF" }}</title>
<style>
 body{font-family:system-ui,Arial,sans-serif;max-width:820px;margin:40px auto;padding:0 16px;background:#0f172a;color:#e2e8f0}
 a{color:#38bdf8} h1,h2{color:#f8fafc}
 .card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px 20px;margin:14px 0}
 code,pre{background:#0b1220;padding:2px 6px;border-radius:6px;color:#a5f3fc}
 pre{padding:12px;overflow:auto}
 input,button,textarea{padding:8px;border-radius:6px;border:1px solid #475569;background:#0b1220;color:#e2e8f0;width:100%;margin:4px 0;box-sizing:border-box}
 button{background:#0ea5e9;color:#001018;font-weight:bold;cursor:pointer;border:none}
 .flag{color:#4ade80;font-weight:bold}
 .err{color:#f87171}
 .solved{color:#4ade80}
 .badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;background:#334155}
 nav a{margin-right:12px}
</style></head><body>
<nav><a href="/">Home</a> | <a href="/scoreboard">Progress</a> | <a href="/logout">Logout</a></nav>
<h1>{{ heading or title }}</h1>
{{ body|safe }}
</body></html>
"""

def render(title, heading, body_html):
    return render_template_string(LAYOUT, title=title, heading=heading, body=body_html)


def solved_set():
    return set(session.get("solved", []))


def mark_solved(cid):
    s = solved_set()
    s.add(cid)
    session["solved"] = list(s)

# ---------------------------------------------------------------------------
# Home / scoreboard / flag submission
# ---------------------------------------------------------------------------
@app.route("/")
def home():
    solved = solved_set()
    rows = ""
    for cid, name, desc, link in CHALLENGES:
        tag = '<span class="badge solved">SOLVED</span>' if cid in solved else '<span class="badge">open</span>'
        rows += f'<div class="card"><h2>{name} {tag}</h2><p>{desc}</p><a href="{link}">Go to challenge &rarr;</a></div>'
    body = f"""
    <p>Welcome! This lab has one challenge per OWASP Top 10 (2021) category.
    Find the flag in each challenge, then submit it below (or you'll be prompted on the challenge page).</p>
    {rows}
    <div class="card">
      <h2>Submit a flag</h2>
      <form method="POST" action="/submit">
        <input name="challenge" placeholder="challenge id, e.g. a01">
        <input name="flag" placeholder="FLAG{{...}}">
        <button type="submit">Submit</button>
      </form>
    </div>
    """
    return render("OWASP Top 10 CTF", "OWASP Top 10 CTF", body)


@app.route("/submit", methods=["POST"])
def submit():
    cid = request.form.get("challenge", "").strip().lower()
    flag = request.form.get("flag", "").strip()
    msg = ""
    if cid in FLAGS and flag == FLAGS[cid]:
        mark_solved(cid)
        msg = f'<p class="flag">Correct! {cid.upper()} marked as solved.</p>'
    else:
        msg = '<p class="err">Incorrect flag (or unknown challenge id).</p>'
    return render("Result", "Flag Submission", msg + '<p><a href="/">&larr; back home</a></p>')


@app.route("/scoreboard")
def scoreboard():
    solved = solved_set()
    body = f"<p>{len(solved)} / {len(FLAGS)} challenges solved.</p><ul>"
    for cid, name, _, _ in CHALLENGES:
        mark = "&#9989;" if cid in solved else "&#11036;"
        body += f"<li>{mark} {name}</li>"
    body += "</ul>"
    return render("Progress", "Your Progress", body)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

# ---------------------------------------------------------------------------
# A01 - Broken Access Control (IDOR)
# ---------------------------------------------------------------------------
@app.route("/a01/login", methods=["GET", "POST"])
def a01_login():
    error = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        cur = get_db().execute("SELECT id FROM a01_users WHERE username=? AND password=?", (u, p))
        row = cur.fetchone()
        if row:
            session["a01_uid"] = row[0]
            return redirect(url_for("a01_account", uid=row[0]))
        error = '<p class="err">Invalid credentials. Try alice / alice123.</p>'
    body = f"""
    {error}
    <form method="POST">
      <input name="username" placeholder="username" value="alice">
      <input name="password" placeholder="password" value="alice123">
      <button type="submit">Login</button>
    </form>
    <p>Hint: only alice/alice123 is a valid demo account. Once logged in, look at the URL.</p>
    """
    return render("A01 Login", "A01: Broken Access Control", body)


@app.route("/a01/account/<int:uid>")
def a01_account(uid):
    if "a01_uid" not in session:
        return redirect(url_for("a01_login"))
    # VULNERABILITY: no check that the logged-in user (session['a01_uid'])
    # matches the requested `uid` -- classic Insecure Direct Object Reference.
    row = get_db().execute(
        "SELECT id, username, email, private_note FROM a01_users WHERE id=?", (uid,)
    ).fetchone()
    if not row:
        return render("A01", "Account", "<p>No such account.</p>")
    body = f"""
    <div class="card">
      <p><b>Account #{row[0]}</b></p>
      <p>Username: {row[1]}</p>
      <p>Email: {row[2]}</p>
      <p>Private note: {row[3]}</p>
    </div>
    <p>You are logged in as user id {session['a01_uid']}. Try changing the id in the URL.</p>
    """
    return render("A01 Account", "A01: Broken Access Control", body)

# ---------------------------------------------------------------------------
# A02 - Cryptographic Failures (weak, hardcoded "encryption")
# ---------------------------------------------------------------------------
def a02_xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

A02_KEY = b"vault42"  # hardcoded key -- the flaw

@app.route("/a02")
def a02():
    secret = FLAGS["a02"].encode()
    ciphertext = base64.b64encode(a02_xor(secret, A02_KEY)).decode()
    body = f"""
    <div class="card">
      <p>Our "Secure Vault" protects secrets using a proprietary encryption scheme.</p>
      <p>Ciphertext (base64): <code>{ciphertext}</code></p>
      <!-- debug: cipher = XOR with static key "vault42", then base64 -->
    </div>
    <p>Hint: view the page source. Weak, hardcoded, reversible "encryption" is a
    Cryptographic Failure -- it's not real encryption at all.</p>
    """
    return render("A02", "A02: Cryptographic Failures", body)

# ---------------------------------------------------------------------------
# A03 - Injection (SQL injection login bypass)
# ---------------------------------------------------------------------------
@app.route("/a03/login", methods=["GET", "POST"])
def a03_login():
    result = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # VULNERABILITY: raw string concatenation into SQL -- classic injection.
        query = f"SELECT username, flag FROM a03_users WHERE username='{u}' AND password='{p}'"
        try:
            cur = get_db().execute(query)
            row = cur.fetchone()
        except sqlite3.Error as e:
            row = None
            result = f'<p class="err">SQL error: {e}</p>'
        if row:
            result = f'<p class="flag">Welcome, {row[0]}! Flag: {row[1]}</p>'
        elif not result:
            result = '<p class="err">Invalid credentials.</p>'
    body = f"""
    {result}
    <form method="POST">
      <input name="username" placeholder="username">
      <input name="password" placeholder="password">
      <button type="submit">Login</button>
    </form>
    <p>Hint: the password for admin is a long random string you'll never guess.
    Can you make the WHERE clause always true instead?</p>
    """
    return render("A03 Login", "A03: Injection", body)

# ---------------------------------------------------------------------------
# A04 - Insecure Design (business logic flaw: negative quantity)
# ---------------------------------------------------------------------------
ITEMS = {"widget": 5, "gadget": 20, "flag_item": 10000}

@app.route("/a04/shop", methods=["GET", "POST"])
def a04_shop():
    if "a04_balance" not in session:
        session["a04_balance"] = 100
    msg = ""
    if request.method == "POST":
        item = request.form.get("item")
        try:
            qty = int(request.form.get("qty", "1"))
        except ValueError:
            qty = 1
        price = ITEMS.get(item)
        if price is None:
            msg = '<p class="err">Unknown item.</p>'
        else:
            # VULNERABILITY: no server-side check that qty > 0, and no check
            # that balance can't go negative before allowing the purchase.
            total = price * qty
            if item == "flag_item":
                if session["a04_balance"] >= total:
                    session["a04_balance"] -= total
                    msg = f'<p class="flag">Purchase complete! Flag: {FLAGS["a04"]}</p>'
                else:
                    msg = '<p class="err">Insufficient balance.</p>'
            else:
                session["a04_balance"] -= total
                msg = f'<p>Bought {qty} x {item} for {total}. New balance: {session["a04_balance"]}</p>'
    body = f"""
    <p>Balance: <b>{session['a04_balance']}</b></p>
    {msg}
    <form method="POST">
      <select name="item">
        <option value="widget">widget (5)</option>
        <option value="gadget">gadget (20)</option>
        <option value="flag_item">flag_item (10000)</option>
      </select>
      <input name="qty" placeholder="quantity" value="1">
      <button type="submit">Buy</button>
    </form>
    <p>Hint: the flag_item costs 10000 and you only start with 100.
    Is quantity validated server-side for the other items?</p>
    <p><a href="/a04/reset">Reset my balance</a></p>
    """
    return render("A04 Shop", "A04: Insecure Design", body)


@app.route("/a04/reset")
def a04_reset():
    session["a04_balance"] = 100
    return redirect(url_for("a04_shop"))

# ---------------------------------------------------------------------------
# A05 - Security Misconfiguration (exposed backup file)
# ---------------------------------------------------------------------------
@app.route("/a05")
def a05():
    body = """
    <p>Our ops team recently migrated this app and mentioned they "always keep a
    backup right next to the source, just in case."</p>
    <p>Hint: web servers are sometimes misconfigured to serve raw files that were
    never meant to be public (.bak, .old, .swp, .git, etc). Try common backup
    filenames under <code>/static/</code>.</p>
    """
    return render("A05", "A05: Security Misconfiguration", body)

# The exposed backup file itself is a real static file (see setup_extra_files()).

# ---------------------------------------------------------------------------
# A06 - Vulnerable and Outdated Components
# ---------------------------------------------------------------------------
A06_CORRECT_CVE = "CVE-2021-23337"  # example: lodash prototype pollution (illustrative)

@app.route("/a06", methods=["GET", "POST"])
def a06():
    msg = ""
    if request.method == "POST":
        answer = request.form.get("cve", "").strip().upper()
        if answer == A06_CORRECT_CVE:
            msg = f'<p class="flag">Correct! Flag: {FLAGS["a06"]}</p>'
        else:
            msg = '<p class="err">Not quite -- check the version numbers against a CVE/vulnerability database.</p>'
    body = f"""
    <div class="card">
      <p>/about page dependency manifest (left in production by mistake):</p>
      <pre>
flask==2.0.1
jinja2==2.11.2
lodash@4.17.15
werkzeug==2.0.1
openssl 1.0.1  (unsupported, EOL)
      </pre>
    </div>
    {msg}
    <form method="POST">
      <input name="cve" placeholder="CVE-XXXX-XXXXX for the outdated component">
      <button type="submit">Submit CVE</button>
    </form>
    <p>Hint: one of these is a well-known outdated JS utility library version
    with a documented, public CVE for prototype pollution. Search a CVE database.</p>
    """
    return render("A06", "A06: Vulnerable and Outdated Components", body)

# ---------------------------------------------------------------------------
# A07 - Identification and Authentication Failures (no rate limiting)
# ---------------------------------------------------------------------------
@app.route("/a07/login", methods=["GET", "POST"])
def a07_login():
    msg = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # VULNERABILITY: no rate limiting, no lockout, no CAPTCHA -- unlimited
        # attempts against a weak password are possible.
        row = get_db().execute(
            "SELECT id FROM a07_users WHERE username=? AND password=?", (u, p)
        ).fetchone()
        if row:
            msg = f'<p class="flag">Login success! Flag: {FLAGS["a07"]}</p>'
        else:
            msg = '<p class="err">Invalid credentials.</p>'
    body = f"""
    {msg}
    <form method="POST">
      <input name="username" placeholder="username" value="admin">
      <input name="password" placeholder="password">
      <button type="submit">Login</button>
    </form>
    <p>Hint: there's no rate limiting or account lockout here. The admin
    password is short and common -- a small wordlist will find it quickly.</p>
    """
    return render("A07 Login", "A07: Identification and Authentication Failures", body)

# ---------------------------------------------------------------------------
# A08 - Software and Data Integrity Failures (insecure deserialization)
# ---------------------------------------------------------------------------
@app.route("/a08", methods=["GET", "POST"])
def a08():
    result = ""
    if request.method == "POST":
        data = request.form.get("data", "")
        try:
            raw = base64.b64decode(data)
            # VULNERABILITY: unpickling attacker-controlled data allows
            # arbitrary code execution via __reduce__.
            obj = pickle.loads(raw)
            result = f'<pre>{obj}</pre>'
        except Exception as e:
            result = f'<p class="err">Error: {e}</p>'
    body = f"""
    <p>This "object import" feature deserializes a base64-encoded pickle blob
    you provide, for "interoperability".</p>
    <form method="POST">
      <textarea name="data" rows="4" placeholder="base64 pickle payload"></textarea>
      <button type="submit">Submit</button>
    </form>
    {result}
    <p>Hint: Python's <code>pickle.loads()</code> on untrusted input is
    equivalent to remote code execution. There's a file called
    <code>flag_a08.txt</code> in the app directory. See SOLUTIONS.md for the
    craft-a-payload technique if you're new to this class of bug.</p>
    """
    return render("A08", "A08: Software and Data Integrity Failures", body)

# ---------------------------------------------------------------------------
# A09 - Security Logging and Monitoring Failures (leaked token via exposed log)
# ---------------------------------------------------------------------------
A09_TOKEN = "dbg_9f83af1c7"

@app.route("/a09")
def a09():
    body = """
    <p>This admin panel doesn't log or alert on anything -- not even
    successful privileged access. Ops also left an old debug log publicly
    reachable at <a href="/static/logs.txt">/static/logs.txt</a>.</p>
    <p>Hint: sensitive data (like tokens) sometimes ends up in logs, and if
    those logs aren't access-controlled or monitored, anyone can read them.</p>
    """
    return render("A09", "A09: Security Logging and Monitoring Failures", body)


@app.route("/a09/secret")
def a09_secret():
    token = request.args.get("token", "")
    if token == A09_TOKEN:
        body = f'<p class="flag">Access granted. Flag: {FLAGS["a09"]}</p>'
    else:
        body = '<p class="err">Invalid or missing token.</p>'
    return render("A09 Secret", "A09: Secret Admin Action", body)

# ---------------------------------------------------------------------------
# A10 - Server-Side Request Forgery
# ---------------------------------------------------------------------------
@app.route("/a10", methods=["GET", "POST"])
def a10():
    result = ""
    if request.method == "POST":
        url = request.form.get("url", "")
        try:
            # VULNERABILITY: server fetches ANY user-supplied URL, including
            # internal/loopback addresses -- classic SSRF.
            r = requests.get(url, timeout=3)
            result = f'<pre>{r.text[:2000]}</pre>'
        except Exception as e:
            result = f'<p class="err">Fetch failed: {e}</p>'
    body = f"""
    <p>URL Preview tool -- paste a link and we'll fetch and show you its content.</p>
    <form method="POST">
      <input name="url" placeholder="https://example.com">
      <button type="submit">Preview</button>
    </form>
    {result}
    <p>Hint: this server can reach itself. There's an internal-only endpoint at
    <code>/internal/flag</code> that only responds to requests originating
    from localhost. Can the preview tool reach it on your behalf?</p>
    """
    return render("A10", "A10: Server-Side Request Forgery", body)


@app.route("/internal/flag")
def internal_flag():
    # "Internal only" -- but SSRF via /a10 lets an external user trigger a
    # request that appears to come from localhost.
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return "Forbidden: internal use only.", 403
    return f"Internal metadata service. Flag: {FLAGS['a10']}"

# ---------------------------------------------------------------------------
# Static/support files created at startup
# ---------------------------------------------------------------------------
def setup_extra_files():
    os.makedirs(os.path.join(APP_DIR, "static"), exist_ok=True)

    # A05: an exposed backup of the "source" containing a flag in a comment
    with open(BACKUP_PATH, "w") as f:
        f.write(f"""# app.py.bak -- old backup, should never have been left in /static
# TODO: remove before deploy!!
# ADMIN_DEBUG_FLAG = "{FLAGS['a05']}"
import flask
print("legacy backup file")
""")

    # A09: a publicly reachable debug log leaking a token
    with open(LOG_PATH, "w") as f:
        f.write(f"""[2024-01-03 02:14:11] DEBUG auth: session created for admin
[2024-01-03 02:14:12] DEBUG auth: debug token issued token={A09_TOKEN} (remember to rotate!)
[2024-01-03 02:15:00] INFO  admin: exported user table
[2024-01-03 02:15:03] DEBUG cleanup: temp files removed
""")

    # A08: the flag file that a successful pickle RCE reads
    with open(FLAG_A08_PATH, "w") as f:
        f.write(FLAGS["a08"] + "\n")


if __name__ == "__main__":
    init_db()
    setup_extra_files()
    print("OWASP Top 10 CTF starting on http://0.0.0.0:5000")
    app.run(host="0.0.0.0", port=5000, debug=False)
