from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from urllib.parse import urlparse, unquote
from datetime import datetime
import re
import sqlite3
import os
import ipaddress

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "cyberbarrier-ai-local-secret-change-before-deployment"
)

DB_PATH = os.environ.get(
    "DATABASE_PATH",
    os.path.join(app.root_path, "cyberbarrier.db")
)


# =====================================
# DATABASE CONNECTION
# =====================================

def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    return conn


# =====================================
# DATABASE SETUP
# =====================================

def init_db():
    conn = get_db_connection()

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT,
                target TEXT,
                score INTEGER,
                result TEXT,
                scanned_at TEXT
            )
        """)

        columns = [
            row[1] for row in
            conn.execute("PRAGMA table_info(scan_history)").fetchall()
        ]

        if "user_id" not in columns:
            conn.execute(
                "ALTER TABLE scan_history ADD COLUMN user_id INTEGER"
            )

        conn.commit()

    finally:
        conn.close()


# IMPORTANT: Initialize database when Gunicorn imports this file.
init_db()


# =====================================
# LOGIN PROTECTION
# =====================================

def login_required(route_function):
    @wraps(route_function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))

        return route_function(*args, **kwargs)

    return wrapper


# =====================================
# SAVE SCAN HISTORY
# =====================================

def save_history(scan_type, target, score, result):
    conn = get_db_connection()

    try:
        conn.execute("""
            INSERT INTO scan_history
            (scan_type, target, score, result, scanned_at, user_id)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            scan_type,
            target[:500],
            score,
            result,
            datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
            session["user_id"]
        ))

        conn.commit()

    finally:
        conn.close()


# =====================================
# SIGNUP
# =====================================

@app.route("/signup", methods=["GET", "POST"])
def signup():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            return "Please fill all fields."

        if len(password) < 8:
            return "Password must contain at least 8 characters."

        hashed_password = generate_password_hash(password)

        conn = get_db_connection()

        try:
            conn.execute("""
                INSERT INTO users (username, email, password)
                VALUES (?, ?, ?)
            """, (username, email, hashed_password))

            conn.commit()

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            return "This email is already registered. Please login."

        finally:
            conn.close()

    return render_template("signup.html")


# =====================================
# LOGIN
# =====================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db_connection()
        conn.row_factory = sqlite3.Row

        try:
            user = conn.execute("""
                SELECT * FROM users WHERE email = ?
            """, (email,)).fetchone()

        finally:
            conn.close()

        if user and check_password_hash(user["password"], password):

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            return redirect(url_for("home"))

        return "Invalid email or password. Please try again."

    return render_template("login.html")


# =====================================
# LOGOUT
# =====================================

@app.route("/logout")
@login_required
def logout():

    session.clear()

    return redirect(url_for("login"))


# =====================================
# USER PROFILE
# =====================================

@app.route("/profile")
@login_required
def profile():

    conn = get_db_connection()
    conn.row_factory = sqlite3.Row

    try:
        user = conn.execute("""
            SELECT username, email FROM users
            WHERE id = ?
        """, (session["user_id"],)).fetchone()

    finally:
        conn.close()

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    return render_template("profile.html", user=user)


# =====================================
# CHANGE PASSWORD
# =====================================

@app.route("/change-password", methods=["POST"])
@login_required
def change_password():

    old_password = request.form.get("old_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if len(new_password) < 8:
        return "New password must contain at least 8 characters."

    if new_password != confirm_password:
        return "New passwords do not match."

    conn = get_db_connection()

    try:
        user = conn.execute("""
            SELECT password FROM users WHERE id = ?
        """, (session["user_id"],)).fetchone()

        if not user or not check_password_hash(user[0], old_password):
            return "Incorrect current password."

        hashed_password = generate_password_hash(new_password)

        conn.execute("""
            UPDATE users SET password = ?
            WHERE id = ?
        """, (hashed_password, session["user_id"]))

        conn.commit()

    finally:
        conn.close()

    return "Password updated successfully! <a href='/profile'>Go Back</a>"


# =====================================
# URL DETECTION ENGINE
# =====================================

def analyze_url(url):

    score = 0
    findings = []

    url = url.strip()

    if len(url) > 2048:
        return 100, "HIGH RISK", [
            "URL exceeds the allowed length."
        ]

    if not url:
        return 0, "LOW RISK", ["No URL provided."]

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()

        if parsed.scheme not in ("http", "https") or not host:
            return 100, "HIGH RISK", [
                "Invalid or unsupported website URL."
            ]

    except Exception:
        return 100, "HIGH RISK", [
            "Invalid URL format detected."
        ]

    # HTTPS CHECK
    if parsed.scheme == "http":
        score += 15
        findings.append(
            "Website does not use HTTPS encryption."
        )

    # IP ADDRESS CHECK
    try:
        ipaddress.ip_address(host)

        score += 30
        findings.append(
            "Website uses a direct IP address instead of a normal domain."
        )

    except ValueError:
        pass

    # USER INFORMATION / @ CHECK
    if "@" in parsed.netloc:
        score += 30
        findings.append(
            "URL contains an unusual @ symbol."
        )

    # URL SHORTENER CHECK
    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "shorturl.at"
    ]

    if host in shorteners:
        score += 20
        findings.append(
            "URL uses a shortened link that hides the destination."
        )

    # SUSPICIOUS KEYWORDS
    suspicious_words = [
        "login",
        "verify",
        "password",
        "prize",
        "claim",
        "free-gift",
        "account-update",
        "secure-login",
        "banking",
        "wallet",
        "otp",
        "signin",
        "confirm"
    ]

    matched_words = [
        word for word in suspicious_words
        if word in url.lower()
    ]

    if matched_words:
        score += min(25, len(matched_words) * 10)
        findings.append(
            "Suspicious URL keywords: " + ", ".join(matched_words)
        )

    # URL LENGTH CHECK
    if len(url) > 100:
        score += 10
        findings.append(
            "Unusually long URL detected."
        )

    # SUBDOMAIN CHECK
    if len(host.split(".")) >= 5:
        score += 15
        findings.append(
            "Unusually high number of subdomains detected."
        )

    # INTERNATIONAL DOMAIN CHECK
    if "xn--" in host:
        score += 20
        findings.append(
            "International domain encoding detected. "
            "Check for possible lookalike characters."
        )

    # HYPHEN CHECK
    if host.count("-") >= 3:
        score += 10
        findings.append(
            "Domain contains an unusually high number of hyphens."
        )

    # URL ENCODING CHECK
    decoded_url = unquote(url)

    if decoded_url != url:
        if re.search(r"javascript:|data:|%00", url, re.I):
            score += 25
            findings.append(
                "Potentially dangerous encoded URL content detected."
            )

    # EXECUTABLE DOWNLOAD CHECK
    if re.search(
        r"\.(exe|apk|bat|scr|msi)(?:$|\?)",
        url,
        re.I
    ):
        score += 25
        findings.append(
            "URL points to a potentially risky executable download."
        )

    # FINAL RISK SCORE
    score = min(score, 100)

    if score >= 70:
        result = "HIGH RISK"
    elif score >= 35:
        result = "SUSPICIOUS"
    else:
        result = "LOW RISK"

    if not findings:
        findings.append(
            "No suspicious indicators detected by local analysis rules."
        )

    return score, result, findings


# =====================================
# PHISHING MESSAGE DETECTOR
# =====================================

def analyze_message(message):

    score = 0
    findings = []

    text = message.lower()

    if re.search(r"urgent|immediately|act now", text):
        score += 20
        findings.append("Urgent language detected.")

    if re.search(r"otp|password|pin", text):
        score += 30
        findings.append("Sensitive information requested.")

    if re.search(r"prize|lottery|you won", text):
        score += 20
        findings.append("Possible fake prize or lottery message.")

    if re.search(r"click here|verify your account", text):
        score += 20
        findings.append("Suspicious call to action detected.")

    if re.search(r"pay now|payment required", text):
        score += 20
        findings.append("Suspicious payment request detected.")

    score = min(score, 100)

    if score >= 50:
        result = "HIGH RISK"
    elif score >= 20:
        result = "SUSPICIOUS"
    else:
        result = "LOW RISK"

    if not findings:
        findings.append(
            "No suspicious indicators detected by current rules."
        )

    return score, result, findings


# =====================================
# DASHBOARD
# =====================================

@app.route("/")
@login_required
def home():

    conn = get_db_connection()
    conn.row_factory = sqlite3.Row

    user_id = session["user_id"]

    try:
        history = conn.execute("""
            SELECT * FROM scan_history
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 10
        """, (user_id,)).fetchall()

        total_scans = conn.execute("""
            SELECT COUNT(*) FROM scan_history
            WHERE user_id = ?
        """, (user_id,)).fetchone()[0]

        high_risk = conn.execute("""
            SELECT COUNT(*) FROM scan_history
            WHERE user_id = ? AND result = 'HIGH RISK'
        """, (user_id,)).fetchone()[0]

        safe_scans = conn.execute("""
            SELECT COUNT(*) FROM scan_history
            WHERE user_id = ? AND result = 'LOW RISK'
        """, (user_id,)).fetchone()[0]

        suspicious_scans = conn.execute("""
            SELECT COUNT(*) FROM scan_history
            WHERE user_id = ? AND result = 'SUSPICIOUS'
        """, (user_id,)).fetchone()[0]

    finally:
        conn.close()

    return render_template(
        "index.html",
        history=history,
        total_scans=total_scans,
        high_risk=high_risk,
        safe_scans=safe_scans,
        suspicious_scans=suspicious_scans
    )


# =====================================
# URL SCAN ROUTE
# =====================================

@app.route("/scan-url", methods=["POST"])
@login_required
def scan_url():

    url = request.form.get("url", "").strip()

    if not url:
        return "Please enter a URL."

    score, result, findings = analyze_url(url)

    save_history(
        "URL Scan",
        url,
        score,
        result
    )

    return render_template(
        "result.html",
        title="Advanced Website Security Analysis",
        score=score,
        result=result,
        findings=findings
    )


# =====================================
# MESSAGE SCAN ROUTE
# =====================================

@app.route("/scan-message", methods=["POST"])
@login_required
def scan_message():

    message = request.form.get("message", "").strip()

    if not message:
        return "Please enter a message."

    if len(message) > 10000:
        return "Message is too long. Please enter a shorter message."

    score, result, findings = analyze_message(message)

    save_history(
        "Message Scan",
        message,
        score,
        result
    )

    return render_template(
        "result.html",
        title="Phishing Message Analysis",
        score=score,
        result=result,
        findings=findings
    )


# =====================================
# START APPLICATION
# =====================================

if __name__ == "__main__":

    print("====================================")
    print(" CYBERBARRIER AI")
    print(" Free Security Detection Engine")
    print("====================================")

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
