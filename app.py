import pyotp
import qrcode
import io
import base64

from flask import Flask, render_template, request, redirect, session
from flask_sqlalchemy import SQLAlchemy
import bcrypt

app = Flask(__name__)
app.secret_key = "supersecretkey"

# =========================
# DATABASE CONFIG
# =========================
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///users.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

# =========================
# DATABASE MODEL
# =========================
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True)
    password = db.Column(db.LargeBinary)
    otp_secret = db.Column(db.String(32))

# Create DB
with app.app_context():
    db.create_all()

# =========================
# ROUTES
# =========================

@app.route("/")
def home():
    return redirect("/login")

# -------------------------
# REGISTER
# -------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        hashed_pw = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

        secret = pyotp.random_base32()

        new_user = User(
            username=username,
            password=hashed_pw,
            otp_secret=secret
        )

        db.session.add(new_user)
        db.session.commit()

        return redirect("/login")

    return render_template("register.html")

# -------------------------
# LOGIN (STEP 1)
# -------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"].strip()

        user = User.query.filter_by(username=username).first()

        if user and bcrypt.checkpw(password.encode("utf-8"), user.password):
            session["temp_user"] = username
            return redirect("/verify-otp")

        return "Invalid credentials"

    return render_template("login.html")

# -------------------------
# OTP VERIFICATION (STEP 2)
# -------------------------
@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    if "temp_user" not in session:
        return redirect("/login")

    user = User.query.filter_by(username=session["temp_user"]).first()

    if request.method == "POST":
        otp = request.form["otp"]

        totp = pyotp.TOTP(user.otp_secret)

        if totp.verify(otp):
            session["user"] = user.username
            session.pop("temp_user")
            return redirect("/dashboard")

        return "Invalid OTP"

    return '''
    <h2>OTP Verification</h2>
    <form method="POST">
        <input name="otp" placeholder="Enter OTP">
        <button type="submit">Verify</button>
    </form>

    <p><a href="/qrcode">Show QR Code</a></p>
    '''

# -------------------------
# QR CODE (FIXED)
# -------------------------
@app.route("/qrcode")
def qrcode_page():
    if "temp_user" not in session:
        return redirect("/login")

    user = User.query.filter_by(username=session["temp_user"]).first()

    otp_uri = pyotp.TOTP(user.otp_secret).provisioning_uri(
        name=user.username,
        issuer_name="Secure Login System"
    )

    img = qrcode.make(otp_uri)

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)

    img_base64 = base64.b64encode(buffer.getvalue()).decode()

    return f'''
    <h2>Scan QR in Google Authenticator</h2>
    <img src="data:image/png;base64,{img_base64}">
    '''

# -------------------------
# DASHBOARD (PROTECTED)
# -------------------------
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")

    return render_template("dashboard.html", user=session["user"])

# -------------------------
# LOGOUT
# -------------------------
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

# -------------------------
# TEST ROUTE
# -------------------------
@app.route("/test")
def test():
    return "FLASK IS WORKING PERFECTLY"

# =========================
# RUN APP
# =========================
if __name__ == "__main__":
    app.run(debug=True)