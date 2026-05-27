# Secure Login System using Flask + SQLite + bcrypt
# Install required packages before running:
# pip install flask bcrypt pyotp qrcode pillow

from flask import Flask, render_template_string, request, redirect, session, url_for
import sqlite3
import bcrypt
import pyotp
import qrcode
import os

app = Flask(__name__)
app.secret_key = "super_secret_key_change_this"

DATABASE = "users.db"

# ---------------- DATABASE SETUP ---------------- #

def init_db():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password BLOB NOT NULL,
        secret TEXT NOT NULL
    )
    """)

    conn.commit()
    conn.close()

init_db()

# ---------------- HTML TEMPLATES ---------------- #

home_page = """
<h2>Secure Login System</h2>

{% if 'user' in session %}
    <p>Welcome, {{ session['user'] }}</p>
    <a href="/dashboard">Dashboard</a><br><br>
    <a href="/logout">Logout</a>
{% else %}
    <a href="/register">Register</a><br><br>
    <a href="/login">Login</a>
{% endif %}
"""

register_page = """
<h2>Register</h2>

<form method="POST">
    Username:<br>
    <input type="text" name="username" required><br><br>

    Password:<br>
    <input type="password" name="password" required><br><br>

    <input type="submit" value="Register">
</form>

<p>{{ message }}</p>

<a href="/">Home</a>
"""

login_page = """
<h2>Login</h2>

<form method="POST">
    Username:<br>
    <input type="text" name="username" required><br><br>

    Password:<br>
    <input type="password" name="password" required><br><br>

    <input type="submit" value="Login">
</form>

<p>{{ message }}</p>

<a href="/">Home</a>
"""

verify_page = """
<h2>2FA Verification</h2>

<form method="POST">
    Enter OTP:<br>
    <input type="text" name="otp" required><br><br>

    <input type="submit" value="Verify">
</form>

<p>{{ message }}</p>
"""

dashboard_page = """
<h2>Dashboard</h2>

<p>You are logged in as {{ session['user'] }}</p>

<a href="/logout">Logout</a>
"""

# ---------------- ROUTES ---------------- #

@app.route("/")
def home():
    return render_template_string(home_page)

# ---------------- REGISTER ---------------- #

@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""

    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        # Basic Input Validation
        if len(username) < 3:
            message = "Username must be at least 3 characters"
            return render_template_string(register_page, message=message)

        if len(password) < 6:
            message = "Password must be at least 6 characters"
            return render_template_string(register_page, message=message)

        # Hash Password
        hashed_password = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        )

        # Generate 2FA Secret
        secret = pyotp.random_base32()

        try:
            conn = sqlite3.connect(DATABASE)
            cursor = conn.cursor()

            # SQL Injection Protected using parameterized query
            cursor.execute(
                "INSERT INTO users (username, password, secret) VALUES (?, ?, ?)",
                (username, hashed_password, secret)
            )

            conn.commit()
            conn.close()

            # Generate QR Code for Google Authenticator
            totp = pyotp.TOTP(secret)
            uri = totp.provisioning_uri(
                name=username,
                issuer_name="SecureLoginApp"
            )

            qr = qrcode.make(uri)

            if not os.path.exists("static"):
                os.makedirs("static")

            qr_path = f"static/{username}_qr.png"
            qr.save(qr_path)

            message = f"""
            Registration successful!<br><br>
            Scan this QR Code using Google Authenticator:<br><br>
            <img src='/{qr_path}' width='200'><br><br>
            Then login normally.
            """

        except sqlite3.IntegrityError:
            message = "Username already exists"

    return render_template_string(register_page, message=message)

# ---------------- LOGIN ---------------- #

@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""

    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()

        cursor.execute(
            "SELECT password, secret FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()
        conn.close()

        if user:
            stored_password = user[0]
            secret = user[1]

            if bcrypt.checkpw(password.encode("utf-8"), stored_password):
                session["temp_user"] = username
                session["secret"] = secret
                return redirect("/verify")

        message = "Invalid username or password"

    return render_template_string(login_page, message=message)

# ---------------- 2FA VERIFY ---------------- #

@app.route("/verify", methods=["GET", "POST"])
def verify():
    message = ""

    if "temp_user" not in session:
        return redirect("/login")

    if request.method == "POST":
        otp = request.form["otp"]

        totp = pyotp.TOTP(session["secret"])

        if totp.verify(otp):
            session["user"] = session["temp_user"]

            session.pop("temp_user", None)
            session.pop("secret", None)

            return redirect("/dashboard")

        else:
            message = "Invalid OTP"

    return render_template_string(verify_page, message=message)

# ---------------- DASHBOARD ---------------- #

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")

    return render_template_string(dashboard_page)

# ---------------- LOGOUT ---------------- #

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

# ---------------- MAIN ---------------- #

if __name__ == "__main__":
    app.run(debug=True)