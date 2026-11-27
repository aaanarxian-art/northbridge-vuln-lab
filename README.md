# Northbridge University — Vulnerable Web Lab

A **deliberately vulnerable** university website for practising ethical hacking on your own machine — similar in spirit to DVWA, but themed as a university portal (student login, course catalogue, grades, freedom wall, library, IT services, registrar).

Every vulnerable feature has two modes, switched from the top bar:

| Level | What it does |
|---|---|
| **Low** | Intentionally vulnerable. Attack it and capture the `FLAG{...}` strings. |
| **Secure** | The patched version of the same feature. Repeat the attack, watch it fail, then read `app.py` to see why. |

> ⚠️ **Warning:** this app contains real OS command injection, SQL injection and path traversal. Anyone who can reach it can run commands on your machine. It listens on `127.0.0.1` (your own machine only) by default. **Never** deploy it to a public server, and only attack systems you own or have written permission to test.

## Vulnerabilities included

| # | Vulnerability | Where | OWASP Top 10 (2021) |
|---|---|---|---|
| 1 | SQL injection — login bypass | Portal Sign in | A03 Injection |
| 2 | SQL injection — UNION data dump | Courses search | A03 Injection |
| 3 | Reflected XSS | Courses search | A03 Injection |
| 4 | Stored XSS | Freedom Wall | A03 Injection |
| 5 | IDOR | My Grades | A01 Broken Access Control |
| 6 | Broken access control (client cookie) | Registrar | A01 Broken Access Control |
| 7 | CSRF | Account settings | A01 / A04 |
| 8 | OS command injection | IT Services ping tool | A03 Injection |
| 9 | Path traversal | Library downloads | A01 Broken Access Control |
| 10 | Unrestricted file upload | Library uploads | A04 Insecure Design |

Also: verbose SQL errors, plaintext passwords and no brute-force protection in Low mode. Secure mode adds hashed passwords, a login lockout, CSRF tokens, a Content-Security-Policy and other security headers, and an open-redirect check.

Hints are on the **Challenges** page inside the app. Full walkthroughs are in [`SOLUTIONS.md`](SOLUTIONS.md) (spoilers).

## Install on Kali Linux

```bash
git clone https://github.com/<your-username>/northbridge-vuln-lab.git
cd northbridge-vuln-lab
chmod +x install.sh
./install.sh          # creates a Python virtualenv and installs Flask
./run.sh              # starts the lab
```

Open **http://127.0.0.1:5000** in Firefox.

Manual install, if you prefer:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

### Options

```bash
python3 app.py --reset            # wipe the database and uploads first
python3 app.py --port 8080        # use a different port
python3 app.py --host 0.0.0.0     # expose to your LAN — ONLY on an isolated lab network
```

You can also hit **Reset** in the top bar at any time.

### Test accounts

| Username | Password | Role |
|---|---|---|
| `jdoe` | `password123` | student |
| `msantos` | `sunshine` | student |
| `prof.reyes` | `Teach2026` | faculty |
| `admin` | *(find a way in)* | admin |

## Suggested setup

- Run it inside your Kali VM, not on your main computer.
- If you attack it from a second VM, use a **host-only** or internal network adapter so it's never reachable from the internet.
- Proxy Firefox through **Burp Suite** (127.0.0.1:8080) to see and modify every request. If Burp uses port 8080, keep the lab on 5000.

## Project layout

```
app.py              all routes; every vulnerable/secure pair is commented
templates/          Jinja2 pages
static/style.css    university theme
data/               SQLite DB, library docs and flags (created on first run)
uploads/            student uploads (cleared on reset)
```

## License

MIT — for educational use. The author accepts no responsibility for misuse.
