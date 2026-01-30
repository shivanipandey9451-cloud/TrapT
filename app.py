# app.py
from flask import Flask, render_template, request, redirect, url_for, session, flash
from dotenv import load_dotenv
import sqlite3
import os

import os
from werkzeug.security import generate_password_hash, check_password_hash
from authlib.integrations.flask_client import OAuth

load_dotenv() 
# ---- Config ----
app = Flask(__name__)
app.secret_key = os.environ.get("TRUSTTRAP_SECRET", "change_this_secret_now")  # change in production

# Optional: set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET as env vars
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET")

# ---- OAuth (Google) ----
oauth = OAuth(app)
if GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET:
    google = oauth.register(
        name='google',
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        access_token_url='https://oauth2.googleapis.com/token',
        authorize_url='https://accounts.google.com/o/oauth2/v2/auth',
        api_base_url='https://www.googleapis.com/oauth2/v2/',
        client_kwargs={'scope': 'openid email profile'},
    userinfo_endpoint='https://openidconnect.googleapis.com/v2/userinfo',
    jwks_uri = "https://www.googleapis.com/oauth2/v3/certs"
    )
else:
    google = None  # Google login unavailable until env vars set

# ---- SQLite helpers ----
DB_PATH = "trusttrap.db"

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT,
      email TEXT UNIQUE,
      password TEXT
    )""")
    c.execute("""
    CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      input_text TEXT,
      result TEXT,
      scan_type TEXT,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")
    conn.commit()
    conn.close()

init_db()

# ---- Simple heuristics ----
def detect_phishing_url(url: str) -> bool:
    s = (url or "").lower()
    keywords = ["login", "verify", "secure", "update", "account", "confirm", "@", "click"]
    return any(k in s for k in keywords)

def detect_phishing_email(text: str) -> bool:
    s = (text or "").lower()
    phrases = ["urgent", "verify your account", "update password", "click here", "you won", "free money"]
    return any(p in s for p in phrases)

# ---- Routes ----
@app.route("/")
def index():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template("index.html", username=session.get("username"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        if not username or not email or not password:
            flash("All fields are required", "danger")
            return redirect(url_for("register"))
        pw_hash = generate_password_hash(password)
        conn = get_db_connection()
        try:
            conn.execute("INSERT INTO users (username,email,password) VALUES (?, ?, ?)", (username, email, pw_hash))
            conn.commit()
            flash("Account created — please login", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Email already registered", "danger")
        finally:
            conn.close()
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()
        if user and user["password"] and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("Logged in", "success")
            return redirect(url_for("index"))
        flash("Invalid credentials", "danger")
    return render_template("login.html", google_enabled=(google is not None))

@app.route("/login/google")
def login_google():
    if not google:
        flash("Google login not configured. Set GOOGLE_CLIENT_ID & SECRET env vars.", "warning")
        return redirect(url_for("login"))
    redirect_uri = url_for("google_authorized", _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route("/login/google/authorized")
def google_authorized():
    if not google:
        flash("Google login not configured.", "warning")
        return redirect(url_for("login"))
    token = google.authorize_access_token()
    if not token:
        flash("Google login failed", "danger")
        return redirect(url_for("login"))
    resp = google.get("userinfo")
    user_info = resp.json()
    email = (user_info.get("email") or "").lower()
    name = user_info.get("name") or email.split("@")[0]
    if not email:
        flash("Could not get email from Google", "danger")
        return redirect(url_for("login"))
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not user:
        conn.execute("INSERT INTO users (username,email,password) VALUES (?, ?, ?)",
                     (name, email, generate_password_hash("google-oauth")))
        conn.commit()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    flash("Logged in with Google", "success")
    return redirect(url_for("index"))

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out", "info")
    return redirect(url_for("login"))

@app.route("/url", methods=["GET", "POST"])
def url_detector():
    if "user_id" not in session:
        return redirect(url_for("login"))
    result = None
    flagged = False
    if request.method == "POST":
        url = request.form["url"].strip()
        flagged = detect_phishing_url(url)
        result = "Phishing" if flagged else "Safe"
        conn = get_db_connection()
        conn.execute("INSERT INTO scans (user_id, input_text, result, scan_type) VALUES (?, ?, ?, ?)",
                     (session["user_id"], url, result, "URL"))
        conn.commit()
        conn.close()
    return render_template("url.html", result=result, flagged=flagged)

@app.route("/email", methods=["GET", "POST"])
def email_detector():
    if "user_id" not in session:
        return redirect(url_for("login"))
    result = None
    flagged = False
    if request.method == "POST":
        email_text = request.form["email"].strip()
        flagged = detect_phishing_email(email_text)
        result = "Phishing" if flagged else "Safe"
        conn = get_db_connection()
        conn.execute("INSERT INTO scans (user_id, input_text, result, scan_type) VALUES (?, ?, ?, ?)",
                     (session["user_id"], email_text, result, "Email"))
        conn.commit()
        conn.close()
    return render_template("email.html", result=result, flagged=flagged)

@app.route("/history")
def history():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM scans WHERE user_id = ? ORDER BY created_at DESC", (session["user_id"],)).fetchall()
    conn.close()
    return render_template("history.html", scans=rows)

# ---- Run ----
if __name__ == "__main__":
    # app.run(debug=True)
    app.run(host='0.0.0.0', port=5000)

