#!/usr/bin/env python3
"""
Northbridge University Portal  --  a DELIBERATELY VULNERABLE web app
for practising ethical hacking on your OWN machine / lab VM.

  !!  DO NOT expose this to the internet or an untrusted network.  !!
  It contains real command-injection, SQL injection, path traversal, etc.

Every vulnerable feature has two modes, switched from the top bar:
  * LOW     -> intentionally vulnerable (attack it)
  * SECURE  -> the fixed version (study how the fix works)
"""
import argparse
import ipaddress
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import time
import uuid
from functools import wraps

from flask import (Flask, abort, flash, g, make_response, redirect,
                   render_template, request, send_from_directory, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
DB_PATH = os.path.join(DATA, "northbridge.db")
DOCS_DIR = os.path.join(DATA, "docs")
UPLOAD_DIR = os.path.join(BASE, "uploads")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("NBU_SECRET", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024  # 8 MB hard cap

ALLOWED_UPLOADS = {"pdf", "png", "jpg", "jpeg", "txt", "docx"}
FAILED_LOGINS = {}  # username -> [count, first_fail_ts]  (secure-mode lockout)


# --------------------------------------------------------------------------- #
#  Database
# --------------------------------------------------------------------------- #
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


SEED_USERS = [
    # id, username, password, role, full name, email, student no
    (1, "admin", "Adm1n!Northbridge#2026", "admin", "Dr. Eleanor Vance", "registrar@northbridge.edu", "STAFF-0001"),
    (2, "jdoe", "password123", "student", "John Doe", "jdoe@northbridge.edu", "2026-10442"),
    (3, "msantos", "sunshine", "student", "Maria Santos", "msantos@northbridge.edu", "2026-10587"),
    (4, "prof.reyes", "Teach2026", "faculty", "Prof. Antonio Reyes", "areyes@northbridge.edu", "FAC-0219"),
    (1337, "k.hidden", "x9!Lq#zz", "student", "Kai Hidden", "khidden@northbridge.edu", "2026-13370"),
]

SEED_COURSES = [
    ("CS101", "Introduction to Programming", "Prof. Antonio Reyes"),
    ("CS210", "Data Structures and Algorithms", "Dr. Lena Park"),
    ("CS330", "Database Systems", "Prof. Antonio Reyes"),
    ("CS345", "Computer Networks", "Dr. Samuel Okafor"),
    ("CY400", "Offensive Security Fundamentals", "Dr. Eleanor Vance"),
    ("CY410", "Secure Software Development", "Dr. Lena Park"),
    ("MA201", "Discrete Mathematics", "Dr. Hana Kim"),
    ("EN105", "Technical Writing", "Prof. Grace Liu"),
]

SEED_GRADES = [
    (2, "CS101", "1.75"), (2, "CS210", "2.25"), (2, "MA201", "3.00"),
    (3, "CS101", "1.25"), (3, "CS330", "1.50"), (3, "EN105", "1.00"),
    (1337, "CY400", "1.00 -- FLAG{idor_n0_0wnership_check}"),
]


def init_db():
    os.makedirs(DATA, exist_ok=True)
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE,
            password TEXT,            -- plaintext ON PURPOSE (used by LOW mode)
            password_hash TEXT,       -- what a real app should store
            role TEXT, full_name TEXT, email TEXT, student_no TEXT);
        CREATE TABLE courses(code TEXT PRIMARY KEY, title TEXT, instructor TEXT);
        CREATE TABLE grades(id INTEGER PRIMARY KEY, user_id INTEGER, course TEXT, grade TEXT);
        CREATE TABLE posts(id INTEGER PRIMARY KEY, author TEXT, content TEXT, created TEXT);
        CREATE TABLE secrets(name TEXT, value TEXT);
    """)
    for u in SEED_USERS:
        db.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)",
                   (u[0], u[1], u[2], generate_password_hash(u[2]), u[3], u[4], u[5], u[6]))
    db.executemany("INSERT INTO courses VALUES (?,?,?)", SEED_COURSES)
    db.executemany("INSERT INTO grades(user_id, course, grade) VALUES (?,?,?)", SEED_GRADES)
    db.executemany("INSERT INTO posts(author, content, created) VALUES (?,?,?)", [
        ("prof.reyes", "Welcome to CS330! Midterm project groups are due Friday.", "2026-11-20 09:12"),
        ("msantos", "Anyone want to form a study group for Discrete Math?", "2026-11-22 18:40"),
    ])
    db.executemany("INSERT INTO secrets VALUES (?,?)", [
        ("union_flag", "FLAG{un10n_s3lect_dumps_hidden_tables}"),
        ("db_backup_key", "nbu-backup-7f3a9c"),
    ])
    db.commit()
    db.close()

    # Flags placed on disk
    os.makedirs(os.path.join(DATA, "secret"), exist_ok=True)
    with open(os.path.join(DATA, "secret", "flag.txt"), "w") as f:
        f.write("FLAG{p4th_tr4versal_escaped_the_library}\n")
    with open(os.path.join(DATA, "cmdi_flag.txt"), "w") as f:
        f.write("FLAG{c0mmand_injecti0n_via_ping}\n")

    # Public "library" documents
    os.makedirs(DOCS_DIR, exist_ok=True)
    docs = {
        "CS330_syllabus.txt": "CS330 Database Systems -- Syllabus\nWeek 1: Relational model\nWeek 2: SQL\nWeek 3: Normalization\n",
        "student_handbook.txt": "Northbridge University Student Handbook (2026 edition)\nAcademic integrity is expected of all students.\n",
        "academic_calendar.txt": "AY 2026-2027\nFirst semester: Aug 10 - Dec 18\nSecond semester: Jan 11 - May 21\n",
    }
    for name, body in docs.items():
        with open(os.path.join(DOCS_DIR, name), "w") as f:
            f.write(body)

    # Clear uploads
    shutil.rmtree(UPLOAD_DIR, ignore_errors=True)
    os.makedirs(UPLOAD_DIR, exist_ok=True)


# --------------------------------------------------------------------------- #
#  Helpers
# --------------------------------------------------------------------------- #
def level():
    return session.get("level", "low")


def is_secure():
    return level() == "secure"


def current_user():
    uid = session.get("user_id")
    if uid is None:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if session.get("user_id") is None:
            flash("Please sign in to the student portal first.", "warn")
            return redirect(url_for("login", next=request.path))
        return fn(*a, **kw)
    return wrapper


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    sent = request.form.get("csrf_token", "")
    if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
        abort(400, "CSRF token missing or invalid.")


@app.context_processor
def inject():
    return {"level": level(), "user": current_user(), "csrf_token": csrf_token}


@app.after_request
def security_headers(resp):
    if is_secure():
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors 'none'")
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
    return resp


# --------------------------------------------------------------------------- #
#  General pages
# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    posts = get_db().execute("SELECT * FROM posts ORDER BY id DESC LIMIT 3").fetchall()
    return render_template("index.html", posts=posts)


@app.route("/security", methods=["GET", "POST"])
def security():
    if request.method == "POST":
        lv = request.form.get("level")
        if lv in ("low", "secure"):
            session["level"] = lv
            flash(f"Security level set to {lv.upper()}.", "ok")
        return redirect(request.form.get("back") or url_for("index"))
    return render_template("security.html")


@app.route("/reset", methods=["POST"])
def reset():
    init_db()
    lv = level()
    session.clear()
    session["level"] = lv
    flash("Database and files reset to a clean state.", "ok")
    return redirect(url_for("index"))


@app.route("/challenges")
def challenges():
    return render_template("challenges.html")


# --------------------------------------------------------------------------- #
#  1. Login  --  SQL injection / brute force
# --------------------------------------------------------------------------- #
@app.route("/login", methods=["GET", "POST"])
def login():
    sql_shown = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()
        row = None
        db_error = False

        if not is_secure():
            # VULNERABLE: user input glued straight into SQL
            sql_shown = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
            try:
                row = db.execute(sql_shown).fetchone()
            except sqlite3.Error as e:
                flash(f"Database error: {e}", "err")  # VULNERABLE: leaks SQL errors
                db_error = True
        else:
            # SECURE: lockout, parameterised query, hashed password check
            rec = FAILED_LOGINS.get(username)
            if rec and rec[0] >= 5 and time.time() - rec[1] < 60:
                flash("Too many failed attempts. Try again in a minute.", "err")
                return render_template("login.html")
            cand = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if cand and check_password_hash(cand["password_hash"], password):
                row = cand
                FAILED_LOGINS.pop(username, None)
            else:
                c = FAILED_LOGINS.setdefault(username, [0, time.time()])
                if time.time() - c[1] > 60:
                    c[:] = [0, time.time()]
                c[0] += 1

        if row:
            lv = level()
            session.clear()                # SECURE habit: new session on login
            session["level"] = lv
            session["user_id"] = row["id"]
            flash(f"Welcome back, {row['full_name']}!", "ok")
            nxt = request.args.get("next", "")
            if is_secure() and not (nxt.startswith("/") and not nxt.startswith("//")):
                nxt = ""                   # SECURE: block open redirects
            resp = make_response(redirect(nxt or url_for("dashboard")))
            if not is_secure():
                # VULNERABLE: authorisation decided by a client-side cookie
                resp.set_cookie("role", row["role"])
            return resp
        if not db_error:
            flash("Invalid username or password.", "err")
    return render_template("login.html", sql_shown=sql_shown)


@app.route("/logout")
def logout():
    lv = level()
    session.clear()
    session["level"] = lv
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie("role")
    return resp


@app.route("/dashboard")
@login_required
def dashboard():
    u = current_user()
    flag = "FLAG{sql1_l0gin_byp4ss_as_admin}" if u["role"] == "admin" else None
    return render_template("dashboard.html", flag=flag)


# --------------------------------------------------------------------------- #
#  2. Course catalogue  --  reflected XSS + UNION-based SQL injection
# --------------------------------------------------------------------------- #
@app.route("/courses")
def courses():
    q = request.args.get("q", "")
    db = get_db()
    rows, error = [], None
    if not is_secure():
        sql = f"SELECT code, title, instructor FROM courses WHERE title LIKE '%{q}%' OR code LIKE '%{q}%'"
        try:
            rows = db.execute(sql).fetchall()
        except sqlite3.Error as e:
            error = str(e)
    else:
        like = f"%{q}%"
        rows = db.execute("SELECT code, title, instructor FROM courses WHERE title LIKE ? OR code LIKE ?",
                          (like, like)).fetchall()
    return render_template("courses.html", q=q, rows=rows, error=error)


# --------------------------------------------------------------------------- #
#  3. Freedom Wall forum  --  stored XSS + CSRF
# --------------------------------------------------------------------------- #
@app.route("/forum", methods=["GET", "POST"])
@login_required
def forum():
    db = get_db()
    if request.method == "POST":
        if is_secure():
            check_csrf()
        content = request.form.get("content", "").strip()
        if is_secure() and len(content) > 1000:
            flash("Post too long (max 1000 characters).", "err")
        elif content:
            db.execute("INSERT INTO posts(author, content, created) VALUES (?,?,datetime('now','localtime'))",
                       (current_user()["username"], content))
            db.commit()
            flash("Posted to the Freedom Wall.", "ok")
        return redirect(url_for("forum"))
    posts = db.execute("SELECT * FROM posts ORDER BY id DESC").fetchall()
    return render_template("forum.html", posts=posts)


# --------------------------------------------------------------------------- #
#  4. Grades  --  IDOR (insecure direct object reference)
# --------------------------------------------------------------------------- #
@app.route("/grades")
@login_required
def grades():
    me = current_user()
    sid = request.args.get("student_id", type=int, default=me["id"])
    if is_secure() and sid != me["id"] and me["role"] not in ("admin", "faculty"):
        abort(403)
    db = get_db()
    student = db.execute("SELECT id, full_name, student_no FROM users WHERE id = ?", (sid,)).fetchone()
    if not student:
        abort(404)
    rows = db.execute("SELECT g.course, c.title, g.grade FROM grades g LEFT JOIN courses c ON c.code = g.course "
                      "WHERE g.user_id = ?", (sid,)).fetchall()
    return render_template("grades.html", student=student, rows=rows)


# --------------------------------------------------------------------------- #
#  5. Account settings  --  CSRF password change
# --------------------------------------------------------------------------- #
@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    return render_template("settings.html")


@app.route("/settings/password", methods=["GET", "POST"])
@login_required
def change_password():
    me = current_user()
    db = get_db()
    if not is_secure():
        # VULNERABLE: accepts GET, no CSRF token, no current-password check
        new = request.values.get("new_password", "")
        if not new:
            return redirect(url_for("settings"))
    else:
        if request.method != "POST":
            abort(405)
        check_csrf()
        if not check_password_hash(me["password_hash"], request.form.get("current_password", "")):
            flash("Current password is incorrect.", "err")
            return redirect(url_for("settings"))
        new = request.form.get("new_password", "")
        if len(new) < 10:
            flash("New password must be at least 10 characters.", "err")
            return redirect(url_for("settings"))
    db.execute("UPDATE users SET password = ?, password_hash = ? WHERE id = ?",
               (new, generate_password_hash(new), me["id"]))
    db.commit()
    flash("Password updated.", "ok")
    return redirect(url_for("settings"))


# --------------------------------------------------------------------------- #
#  6. IT Services network diagnostics  --  OS command injection
# --------------------------------------------------------------------------- #
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


@app.route("/it/diagnostics", methods=["GET", "POST"])
@login_required
def diagnostics():
    output = None
    host = request.form.get("host", "")
    if request.method == "POST" and host:
        if not is_secure():
            # VULNERABLE: shell=True with user input
            cmd = f"ping -c 2 {host}"
            try:
                output = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                                        timeout=15, cwd=DATA).stdout or "(no output)"
            except subprocess.TimeoutExpired:
                output = "Command timed out."
        else:
            # SECURE: strict validation + argument list, no shell
            valid = False
            try:
                ipaddress.ip_address(host)
                valid = True
            except ValueError:
                valid = bool(HOST_RE.match(host))
            if not valid:
                flash("Enter a valid IP address or hostname.", "err")
            else:
                try:
                    r = subprocess.run(["ping", "-c", "2", "--", host], capture_output=True,
                                       text=True, timeout=15)
                    output = r.stdout or r.stderr or "(no output)"
                except FileNotFoundError:
                    output = "ping is not installed on this server."
                except subprocess.TimeoutExpired:
                    output = "Command timed out."
    return render_template("diagnostics.html", output=output, host=host)


# --------------------------------------------------------------------------- #
#  7. Library  --  unrestricted file upload + path traversal
# --------------------------------------------------------------------------- #
@app.route("/library")
def library():
    docs = sorted(os.listdir(DOCS_DIR))
    uploads = sorted(os.listdir(UPLOAD_DIR))
    return render_template("library.html", docs=docs, uploads=uploads)


@app.route("/library/download")
def download():
    name = request.args.get("file", "")
    if not is_secure():
        # VULNERABLE: joins user input onto a path, no normalisation
        path = os.path.join(DOCS_DIR, name)
        try:
            with open(path, "rb") as f:
                data = f.read()
        except (OSError, IsADirectoryError):
            abort(404)
        resp = make_response(data)
        resp.headers["Content-Type"] = "text/plain; charset=utf-8"
        return resp
    # SECURE: send_from_directory refuses anything outside DOCS_DIR
    return send_from_directory(DOCS_DIR, name, mimetype="text/plain")


@app.route("/library/upload", methods=["POST"])
@login_required
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Choose a file to upload.", "err")
        return redirect(url_for("library"))
    if not is_secure():
        # VULNERABLE: keeps attacker's filename & extension, served back inline
        f.save(os.path.join(UPLOAD_DIR, os.path.basename(f.filename)))
        flash(f"Uploaded {f.filename}.", "ok")
    else:
        check_csrf()
        name = secure_filename(f.filename)
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if ext not in ALLOWED_UPLOADS:
            flash("File type not allowed. Allowed: " + ", ".join(sorted(ALLOWED_UPLOADS)), "err")
            return redirect(url_for("library"))
        stored = f"{uuid.uuid4().hex}.{ext}"
        f.save(os.path.join(UPLOAD_DIR, stored))
        flash(f"Uploaded as {stored}.", "ok")
    return redirect(url_for("library"))


@app.route("/uploads/<path:name>")
def uploaded(name):
    if is_secure():
        # SECURE: always force download, never render in the site's origin
        return send_from_directory(UPLOAD_DIR, name, as_attachment=True)
    return send_from_directory(UPLOAD_DIR, name)  # VULNERABLE: .html/.svg render inline


# --------------------------------------------------------------------------- #
#  8. Registrar admin panel  --  broken access control
# --------------------------------------------------------------------------- #
@app.route("/admin")
@login_required
def admin():
    if not is_secure():
        if request.cookies.get("role") != "admin":  # VULNERABLE: trusts the client
            abort(403)
    else:
        if current_user()["role"] != "admin":       # SECURE: server-side role
            abort(403)
    users = get_db().execute("SELECT id, username, role, full_name, email, student_no FROM users").fetchall()
    return render_template("admin.html", users=users, flag="FLAG{br0ken_access_c0ntrol_c00kie}")


@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(400)
@app.errorhandler(405)
def http_error(e):
    return render_template("error.html", code=e.code, desc=e.description), e.code


# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Northbridge University vulnerable lab")
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1 = this machine only)")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--reset", action="store_true", help="reset the database before starting")
    args = ap.parse_args()

    if args.reset or not os.path.exists(DB_PATH):
        init_db()
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("\n  WARNING: binding to", args.host, "- anyone on that network can attack this machine.")
        print("  Only do this on an isolated lab network (e.g. a VirtualBox host-only adapter).\n")
    print(f"  Northbridge University lab running at http://{args.host}:{args.port}\n")
    app.run(host=args.host, port=args.port, debug=False)
