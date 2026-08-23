# OWASP Top 10 CTF

A single-file Flask app with one intentionally vulnerable challenge per
category of the **OWASP Top 10 (2021)**. Each challenge hides one flag in
the format `FLAG{...}`. Solve a challenge, then submit the flag on the home
page (or on `/scoreboard`) to track your progress.

> **Run this only in an isolated lab environment** (a local VM, container, or
> network with no other users / no internet-facing exposure). This app
> contains real, working vulnerabilities on purpose, including one that lets
> a client run code on the server (A08).

## Setup

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Browse to **http://127.0.0.1:5000/**. The SQLite DB and support files
(`ctf.db`, `static/logs.txt`, `static/app.py.bak`, `flag_a08.txt`) are
regenerated automatically every time you start the app.

### Optional: Docker

```bash
docker build -t owasp-ctf .
docker run --rm -p 5000:5000 owasp-ctf
```

(See `Dockerfile` included in this package.)

## Challenges

| ID | OWASP Category | Vulnerability | Start here |
|----|-----------------|----------------|------------|
| A01 | Broken Access Control | Insecure Direct Object Reference (IDOR) | `/a01/login` |
| A02 | Cryptographic Failures | Hardcoded key, weak reversible "encryption" | `/a02` |
| A03 | Injection | SQL injection auth bypass | `/a03/login` |
| A04 | Insecure Design | Business-logic flaw (negative quantity) | `/a04/shop` |
| A05 | Security Misconfiguration | Exposed backup file | `/a05` |
| A06 | Vulnerable & Outdated Components | Identify a known CVE from a dependency manifest | `/a06` |
| A07 | Identification & Authentication Failures | No rate limiting / lockout, weak password | `/a07/login` |
| A08 | Software & Data Integrity Failures | Insecure deserialization (pickle RCE) | `/a08` |
| A09 | Security Logging & Monitoring Failures | Publicly exposed log leaking a token | `/a09` |
| A10 | Server-Side Request Forgery (SSRF) | URL-fetch feature reaches internal-only endpoint | `/a10` |

Each in-app challenge page includes an in-universe hint. Full step-by-step
solutions and the reasoning behind each vulnerability are in
`SOLUTIONS.md` — try the challenges first!

## Suggested use

- **Self-paced practice**: work through A01–A10 in order; they roughly
  increase in the amount of security background they assume.
- **Workshop/training**: pair each challenge with a short discussion of the
  real-world root cause and the fix (see "Remediation" notes in
  `SOLUTIONS.md`).
- **Scoring**: `/scoreboard` shows per-browser-session progress (stored in a
  signed cookie, not shared across users) — good enough for a single learner
  or an instructor demoing solutions, not built for a multi-team live
  competition. For that, front it with a real CTF scoring platform
  (e.g. CTFd) and just use this app as the vulnerable target.

## Extending it

Every challenge is an isolated Flask route in `app.py` with a comment marking
the exact line that introduces the vulnerability, so you can:
- swap in your own flags,
- add harder variants (e.g. blind SQLi for A03, JWT alg-confusion for A07),
- or reuse the layout/scoring scaffolding for entirely new challenges.
