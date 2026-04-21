import os
import secrets
import time

from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
import bcrypt

app = Flask(__name__)
app.secret_key = "replace-this-with-a-strong-random-secret-key"

# Use DATABASE_URL from environment if available (for production like Vercel Postgres),
# otherwise fallback to local SQLite database.
database_url = os.environ.get("DATABASE_URL")
if database_url:
    # SQLAlchemy 1.4+ requires 'postgresql://' instead of 'postgres://'
    if database_url.startswith("postgres://"):
        database_url = database_url.replace("postgres://", "postgresql://", 1)
    app.config["SQLALCHEMY_DATABASE_URI"] = database_url
else:
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{os.path.join(app.root_path, 'database.db')}"

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


# --------------------
# DATABASE MODELS
# --------------------

class User(db.Model):
    __tablename__ = "user"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.LargeBinary, nullable=False)


class Vault(db.Model):
    __tablename__ = "vault"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    website = db.Column(db.String(150), nullable=False)
    username = db.Column(db.String(150), nullable=False)
    password = db.Column(db.String(150), nullable=False)


class ShareToken(db.Model):
    __tablename__ = "share_token"

    id = db.Column(db.Integer, primary_key=True)
    entry_id = db.Column(db.Integer, db.ForeignKey("vault.id"), nullable=False)
    token = db.Column(db.String(50), unique=True, nullable=False)
    expires_at = db.Column(db.Integer, nullable=False)


leaked_passwords = [
    "123456",
    "password",
    "admin",
    "qwerty",
    "111111",
    "letmein",
]


def analyze_passwords(entries):
    weak = 0
    reused = 0
    strong = 0

    passwords = [entry.password for entry in entries]

    for password in passwords:
        if len(password) < 8:
            weak += 1
        elif any(keyword in password.lower() for keyword in ["123", "password", "admin", "qwerty"]):
            weak += 1
        else:
            strong += 1

    if len(passwords) != len(set(passwords)):
        reused = len(passwords) - len(set(passwords))

    score = max(100 - (weak * 15 + reused * 10), 0)

    return weak, reused, strong, score


# --------------------
# ROUTES
# --------------------

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Email and password are required.", "danger")
            return redirect(url_for("register"))

        existing_user = User.query.filter_by(email=email).first()
        if existing_user:
            flash("Email is already registered. Please log in.", "warning")
            return redirect(url_for("login"))

        # SECURITY: bcrypt is used to hash the master password before storage.
        # This protects user credentials even if the database file is exposed.
        hashed_pw = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

        new_user = User(email=email, password=hashed_pw)
        db.session.add(new_user)
        db.session.commit()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()

        # SECURITY: bcrypt.checkpw verifies submitted password against hash.
        if user and bcrypt.checkpw(password.encode("utf-8"), user.password):
            # SECURITY: session-based authentication stores logged-in user id.
            session["user_id"] = user.id
            session.permanent = True
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "danger")
        return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.pop("user_id", None)
    flash("You have been logged out.", "info")
    return redirect(url_for("home"))


@app.route("/add", methods=["POST"])
def add_password():
    if "user_id" not in session:
        return redirect(url_for("login"))

    website = request.form.get("website", "").strip()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    if not website or not username or not password:
        flash("All vault fields are required.", "danger")
        return redirect(url_for("dashboard"))

    # SECURITY: user data isolation is enforced by binding entries to session user_id.
    new_entry = Vault(
        user_id=session["user_id"],
        website=website,
        username=username,
        password=password,
    )

    db.session.add(new_entry)
    db.session.commit()

    flash("Vault entry added successfully.", "success")
    return redirect(url_for("dashboard"))


@app.route("/delete/<int:id>")
def delete(id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    entry = Vault.query.get_or_404(id)

    if entry.user_id == session["user_id"]:
        db.session.delete(entry)
        db.session.commit()
        flash("Vault entry deleted.", "info")

    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    # SECURITY: queries are filtered by current session user to prevent cross-user access.
    entries = Vault.query.filter_by(user_id=session["user_id"]).all()
    user = User.query.get(session["user_id"])
    weak, reused, strong, score = analyze_passwords(entries)

    return render_template(
        "dashboard.html",
        entries=entries,
        user_email=user.email if user else "user@securevault",
        active_page="dashboard",
        weak=weak,
        reused=reused,
        strong=strong,
        score=score,
        user_id=session["user_id"],
    )


@app.route("/scan_breaches")
def scan_breaches():
    if "user_id" not in session:
        return redirect(url_for("login"))

    entries = Vault.query.filter_by(user_id=session["user_id"]).all()
    user = User.query.get(session["user_id"])

    compromised = []
    for entry in entries:
        if entry.password.lower() in leaked_passwords:
            compromised.append(entry.website)

    return render_template(
        "breach_report.html",
        compromised=compromised,
        user_email=user.email if user else "user@securevault",
        active_page="dashboard",
        user_id=session["user_id"],
        leaked_passwords=leaked_passwords,
    )


@app.route("/share/<int:id>")
def share_password(id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    entry = Vault.query.get_or_404(id)
    if entry.user_id != session["user_id"]:
        flash("Unauthorized share request.", "danger")
        return redirect(url_for("dashboard"))

    token = secrets.token_hex(8)
    expiry = int(time.time()) + 60

    share = ShareToken(entry_id=entry.id, token=token, expires_at=expiry)
    db.session.add(share)
    db.session.commit()

    share_link = url_for("view_share", token=token)
    flash(f"Share link (expires in 60s): {share_link}", "info")
    return redirect(url_for("dashboard"))


@app.route("/view_share/<token>")
def view_share(token):
    share = ShareToken.query.filter_by(token=token).first()

    if not share:
        return "Invalid link"

    if time.time() > share.expires_at:
        return "Link expired"

    entry = Vault.query.get(share.entry_id)
    if not entry:
        return "Invalid link"

    return f"""
    Website: {entry.website}<br>
    Username: {entry.username}<br>
    Password: {entry.password}
    """


@app.route("/settings", methods=["GET", "POST"])
def settings():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user = User.query.get_or_404(session["user_id"])
    entries_count = Vault.query.filter_by(user_id=user.id).count()

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not current_password or not new_password or not confirm_password:
            flash("All password fields are required.", "danger")
            return redirect(url_for("settings"))

        if not bcrypt.checkpw(current_password.encode("utf-8"), user.password):
            flash("Current password is incorrect.", "danger")
            return redirect(url_for("settings"))

        if len(new_password) < 8:
            flash("New password must be at least 8 characters.", "warning")
            return redirect(url_for("settings"))

        if new_password != confirm_password:
            flash("New password and confirmation do not match.", "warning")
            return redirect(url_for("settings"))

        user.password = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt())
        db.session.commit()

        flash("Master password updated successfully.", "success")
        return redirect(url_for("settings"))

    return render_template(
        "settings.html",
        user_email=user.email,
        entries_count=entries_count,
        active_page="settings",
        user_id=user.id,
    )


@app.route("/support", methods=["GET", "POST"])
def support():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user = User.query.get_or_404(session["user_id"])

    if request.method == "POST":
        subject = request.form.get("subject", "").strip()
        message = request.form.get("message", "").strip()

        if not subject or not message:
            flash("Please provide both subject and message.", "danger")
            return redirect(url_for("support"))

        flash("Support request submitted. We will get back to you soon.", "success")
        return redirect(url_for("support"))

    return render_template(
        "support.html",
        user_email=user.email,
        active_page="support",
    )


# SECURITY NOTE (Zero-Knowledge concept for project explanation):
# A true zero-knowledge architecture means the server never sees plaintext secrets,
# and encryption/decryption occurs client-side with keys unknown to server.
# This educational implementation demonstrates auth/session/data isolation, while
# vault passwords are stored plaintext in DB as required by project schema.


if __name__ == "__main__":
    # Run instructions:
    # 1) Install dependencies: pip install -r requirements.txt
    # 2) Start server: python app.py
    # 3) Open: http://127.0.0.1:5000
    with app.app_context():
        db.create_all()

    app.run(debug=True)