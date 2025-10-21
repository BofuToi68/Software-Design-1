# =============================
# BIG GUINEA PIG 10 (Secured Version - Local Only)
# CSRF protection disabled for internal/local testing
# Includes fixes for SonarQube issues:
# - Constant duplication
# - Secure route methods
# =============================

from flask import Flask, render_template, request, redirect, flash, session, jsonify
import psycopg2
import os
import hashlib
from datetime import datetime, timedelta
import re
from functools import wraps

# =============================
# CONSTANTS
# =============================

# ROUTE PATHS
LOGIN_ROUTE = "/login"
DASHBOARD_ROUTE = "/dashboard"
REPORT_ROUTE = "/report"

# COMMON SQL QUERY
SELECT_SCHEDULES_QUERY = (
    "SELECT id, title, start_date, end_date FROM schedules ORDER BY start_date ASC"
)

# USER ROLES
ROLE_GC = "Garbage Collector"

# =============================
# APP INITIALIZATION
# =============================

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "super-secret")

print("⚠️ CSRF protection intentionally disabled for local/internal testing.")

# =============================
# AUTH DECORATOR
# =============================
def login_required(role=None):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            username = session.get("username")
            if not username:
                flash("Please log in first.", "error")
                return redirect(LOGIN_ROUTE)
            if role and UserRepository.get_position(username) != role:
                flash("Access denied.", "error")
                return redirect(DASHBOARD_ROUTE)
            return f(username, *args, **kwargs)
        return wrapped
    return decorator

# =============================
# DATABASE CONNECTION
# =============================
class Database:
    @staticmethod
    def get_connection():
        return psycopg2.connect(
            dbname=os.getenv("DB_NAME", "postgres"),
            user=os.getenv("DB_USER", "postgres"),
            password=os.getenv("DB_PASSWORD", "root"),
            host=os.getenv("DB_HOST", "localhost"),
            port=os.getenv("DB_PORT", "5432"),
        )

# =============================
# USER REPOSITORY
# =============================
class UserRepository:
    @staticmethod
    def init_table():
        conn = Database.get_connection()
        cur = conn.cursor()
        cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            name VARCHAR(120) NOT NULL,
            age INT NOT NULL,
            gender VARCHAR(10) NOT NULL,
            address VARCHAR(255) NOT NULL,
            position VARCHAR(50) NOT NULL,
            password TEXT NOT NULL
        );
        """)
        conn.commit()
        cur.close()
        conn.close()

    @staticmethod
    def create_user(data):
        conn = Database.get_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO users (name, age, gender, address, position, password)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (
            data["name"].strip(),
            int(data["age"]),
            data["gender"],
            data["address"].strip(),
            data["position"],
            data["password"]
        ))
        conn.commit()
        cur.close()
        conn.close()

    @staticmethod
    def get_password_by_name(name):
        conn = Database.get_connection()
        cur = conn.cursor()
        cur.execute("SELECT password FROM users WHERE name=%s", (name,))
        row = cur.fetchone()
        cur.close()
        conn.close()
        return row[0] if row else None

    @staticmethod
    def get_position(name):
        conn = Database.get_connection()
        cur = conn.cursor()
        cur.execute("SELECT position FROM users WHERE name=%s", (name,))
        row = cur.fetchone()
        cur.close()
        conn.close()
        return row[0] if row else None

# =============================
# SCHEDULE REPOSITORY
# =============================
class ScheduleRepository:
    @staticmethod
    def init_table():
        conn = Database.get_connection()
        cur = conn.cursor()
        cur.execute("""
        CREATE TABLE IF NOT EXISTS schedules (
            id SERIAL PRIMARY KEY,
            created_by VARCHAR(120),
            collector_name VARCHAR(120),
            title VARCHAR(255) NOT NULL,
            start_date TIMESTAMP NOT NULL,
            end_date TIMESTAMP NOT NULL,
            status VARCHAR(50) DEFAULT 'Incomplete'
        );
        """)
        conn.commit()
        cur.close()
        conn.close()

    @staticmethod
    def add_event(created_by, collector_name, title, start_date, end_date, status="Incomplete"):
        conn = Database.get_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO schedules (created_by, collector_name, title, start_date, end_date, status)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (created_by, collector_name, title, start_date, end_date, status))
        conn.commit()
        cur.close()
        conn.close()

    @staticmethod
    def get_events():
        conn = Database.get_connection()
        cur = conn.cursor()
        cur.execute(SELECT_SCHEDULES_QUERY)
        rows = cur.fetchall()
        cur.close()
        conn.close()
        return [{"id": r[0], "title": r[1], "start": str(r[2]), "end": str(r[3])} for r in rows]

# =============================
# VALIDATION AND HELPERS
# =============================
class ValidationStrategy:
    def validate(self, data):
        raise NotImplementedError

class NameValidator(ValidationStrategy):
    def validate(self, data):
        name = data.get("name", "").strip()
        if not name:
            return "Please input name."
        if not re.match(r"^[A-Za-z\s]+$", name):
            return "Invalid input for name."

class AgeValidator(ValidationStrategy):
    def validate(self, data):
        age = data.get("age", "").strip()
        if not age:
            return "Please input age."
        if not age.isdigit():
            return "Age must be a whole number."

class PasswordValidator(ValidationStrategy):
    def validate(self, data):
        pw = data.get("password", "")
        if not pw:
            return "Please input password."
        if len(pw) < 6:
            return "Password must be at least 6 characters long."

class FormValidator:
    def __init__(self, strategies):
        self.strategies = strategies
    def validate(self, data):
        return [err for s in self.strategies if (err := s.validate(data))]

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def login_user(username):
    session["username"] = username

def logout_user():
    session.clear()

# =============================
# LOGIN & REGISTRATION ROUTES
# =============================
@app.route("/", methods=["GET"])
def home():
    return redirect(LOGIN_ROUTE)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        data = request.form
        validator = FormValidator([
            NameValidator(), AgeValidator(), PasswordValidator()
        ])
        errors = validator.validate(data)
        if errors:
            for e in errors:
                flash(e, "error")
            return redirect("/register")

        hashed_pw = hash_password(data["password"])
        position = data.get("position", "Resident")
        UserRepository.create_user({**data, "password": hashed_pw, "position": position})
        login_user(data["name"].strip())
        flash("User registered successfully!", "success")
        return redirect(DASHBOARD_ROUTE)

    return render_template("form.html")

@app.route(LOGIN_ROUTE, methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        pw = request.form.get("password", "")
        if not name or not pw:
            flash("Please provide both name and password.", "error")
            return redirect(LOGIN_ROUTE)

        stored_hash = UserRepository.get_password_by_name(name)
        if stored_hash and hash_password(pw) == stored_hash:
            login_user(name)
            flash("Login successful!", "success")
            return redirect(DASHBOARD_ROUTE)
        else:
            flash("Invalid name or password.", "error")
            return redirect(LOGIN_ROUTE)
    return render_template("login.html")

@app.route("/logout", methods=["GET"])
def logout():
    logout_user()
    flash("User logged out", "success")
    return redirect(LOGIN_ROUTE)

# =============================
# DASHBOARD ROUTES
# =============================
@app.route(DASHBOARD_ROUTE)
@login_required()
def dashboard(username):
    position = UserRepository.get_position(username)
    if position == "Resident":
        return render_template("dashboard_resident.html", username=username)
    elif position == "LGU":
        return render_template("dashboard_lgu.html", username=username)
    elif position == ROLE_GC:
        return render_template("dashboard_gc.html", username=username)
    flash("Unknown user position.", "error")
    return redirect(LOGIN_ROUTE)

# =============================
# REPORT AND EVENT ROUTES
# =============================
@app.route(REPORT_ROUTE, methods=["GET", "POST"])
@login_required()
def report(username):
    position = UserRepository.get_position(username)
    if request.method == "POST" and position != "LGU":
        content = request.form.get("content", "").strip()
        if not content:
            flash("Report cannot be empty.", "error")
            return redirect(REPORT_ROUTE)
        flash("Report submitted successfully!", "success")
        return redirect(REPORT_ROUTE)
    return render_template("report.html", position=position)

@app.route("/events", methods=["GET"])
def events():
    events = ScheduleRepository.get_events()
    return jsonify(events)

# =============================
# TABLE INITIALIZATION
# =============================
def ensure_table_columns(table_name, columns):
    conn = Database.get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT column_name FROM information_schema.columns WHERE table_name=%s;
    """, (table_name,))
    existing_columns = [row[0] for row in cur.fetchall()]
    for col_name, col_def in columns.items():
        if col_name not in existing_columns:
            cur.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def};")
            print(f"Added column '{col_name}' to table '{table_name}'.")
    conn.commit()
    cur.close()
    conn.close()

# =============================
# APP ENTRY POINT
# =============================
if __name__ == "__main__":
    UserRepository.init_table()
    ScheduleRepository.init_table()
    ensure_table_columns("schedules", {
        "collector_name": "VARCHAR(120)",
        "status": "VARCHAR(50) DEFAULT 'Incomplete'"
    })
    print("✅ All tables ensured. Starting BIG GUINEA PIG 10 (Local)...")
    app.run(debug=True, port=5000)