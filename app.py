import json
import os
from datetime import datetime
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from detector import predict_message

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "scamshield-demo-secret-key")

REPORTS_FILE = "reports.json"
USERS_FILE = "users.json"
BUILDER_KEY = os.environ.get("BUILDER_KEY", "builder123")

DEMO_SCAM_NUMBERS = {"1234567890", "911234567890", "0000000000", "9999999999"}
DEMO_SCAM_LINKS = {
    "https://abracadabragiligili.chu",
    "http://abracadabragiligili.chu",
    "abracadabragiligili.chu",
}

RISKY_APP_KEYWORDS = [
    ".apk", "apk", "mod", "crack", "hack", "free", "kyc", "refund",
    "anydesk", "teamviewer", "quicksupport", "rustdesk", "remote",
    "loan", "cashback", "bonus", "update", "verify", "bank"
]


def load_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def load_users():
    users = load_json(USERS_FILE, {})
    if "demo" not in users:
        users["demo"] = {
            "password_hash": generate_password_hash("demo123"),
            "display_name": "Demo User"
        }
        save_json(USERS_FILE, users)
    return users


def get_current_user():
    user_key = session.get("user")
    if not user_key:
        return None
    users = load_users()
    record = users.get(user_key)
    if isinstance(record, dict):
        return record.get("display_name") or user_key
    return session.get("display_name") or user_key


def save_report(sender, details, username):
    reports = load_json(REPORTS_FILE, [])
    reports.insert(0, {
        "sender": sender,
        "details": details,
        "reported_by": username,
        "time": datetime.now().strftime("%d %b %Y, %I:%M %p"),
    })
    save_json(REPORTS_FILE, reports)


@app.route("/")
def home():
    return render_template("index.html", current_user=get_current_user())


@app.route("/check", methods=["POST"])
def check():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    result = predict_message(text)
    return jsonify(result)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        action = request.form.get("action", "login")
        raw_username = " ".join(request.form.get("username", "").split())
        username_key = raw_username.lower()
        password = request.form.get("password", "").strip()
        users = load_users()

        if not raw_username or not password:
            error = "Please enter both username and password."
        elif action == "register":
            if username_key in users:
                error = "Username already exists. Please click Login instead."
            else:
                users[username_key] = {
                    "password_hash": generate_password_hash(password),
                    "display_name": raw_username,
                }
                save_json(USERS_FILE, users)
                session["user"] = username_key
                session["display_name"] = raw_username
                return redirect(url_for("report"))
        else:
            record = users.get(username_key)
            if isinstance(record, dict) and "password_hash" in record:
                valid = check_password_hash(record["password_hash"], password)
                display = record.get("display_name") or raw_username
            elif isinstance(record, dict) and "password" in record:
                valid = record["password"] == password
                display = record.get("display_name") or raw_username
            else:
                valid = record == password
                display = raw_username

            if record is not None and valid:
                session["user"] = username_key
                session["display_name"] = display
                return redirect(url_for("report"))
            else:
                error = "Invalid username or password. Try demo / demo123 or click Sign Up."

    return render_template("login.html", error=error, current_user=get_current_user())


@app.route("/logout")
def logout():
    session.pop("user", None)
    session.pop("display_name", None)
    return redirect(url_for("login"))


@app.route("/check-number", methods=["GET", "POST"])
def check_number():
    phone = ""
    result = ""
    is_scam_num = False
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()
        digits = "".join(ch for ch in phone if ch.isdigit())
        if digits in DEMO_SCAM_NUMBERS:
            is_scam_num = True
            result = "SCAM ALERT: Flagged test/fake sequential or suspicious number pattern. Do not trust calls or messages from this number."
        elif len(digits) < 10:
            is_scam_num = True
            result = "Suspicious Number: Fewer than 10 digits detected. Verify before responding."
        else:
            is_scam_num = False
            result = f"Number format looks valid ({len(digits)} digits). Still avoid sharing OTPs or clicking links from unknown callers."
    return render_template(
        "check_number.html",
        phone=phone,
        result=result,
        is_scam_num=is_scam_num,
        current_user=get_current_user(),
    )


@app.route("/scan", methods=["GET", "POST"])
def scan():
    url = ""
    status = ""
    detail = ""
    is_risky = False
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        lower_url = url.lower()
        suspicious_words = [
            "login", "verify", "kyc", "free", "bonus", "prize",
            "bit.ly", "tinyurl", "abracadabragiligili", ".chu", ".apk"
        ]
        if (
            lower_url in DEMO_SCAM_LINKS
            or not lower_url.startswith("https://")
            or any(word in lower_url for word in suspicious_words)
        ):
            is_risky = True
            status = "SCAM / PHISHING LINK ALERT"
            detail = "High-risk or spoofed link pattern detected. Do not open this link, download files, or enter personal/banking details."
        else:
            is_risky = False
            status = "Basic Check Passed"
            detail = "Link uses HTTPS and shows no obvious keyword flags, though you should still verify the domain carefully."
    return render_template(
        "scan.html",
        url=url,
        status=status,
        detail=detail,
        is_risky=is_risky,
        current_user=get_current_user(),
    )


@app.route("/scan-app", methods=["GET", "POST"])
def scan_app():
    app_name = ""
    status = ""
    detail = ""
    flags = []
    is_risky = False
    if request.method == "POST":
        app_name = request.form.get("app_name", "").strip()
        lower_app = app_name.lower()

        if lower_app.endswith(".apk") or ".apk" in lower_app:
            flags.append("Direct APK file name detected — sideloaded APKs bypass official app store security checks.")
        if any(w in lower_app for w in ["anydesk", "teamviewer", "quicksupport", "rustdesk", "remote"]):
            flags.append("Remote-access tool name detected — commonly abused in bank and digital arrest scams.")
        if any(w in lower_app for w in ["mod", "crack", "hack", "free"]):
            flags.append("Pirated / modded app keyword detected — frequently bundled with malware or spyware.")
        if any(w in lower_app for w in ["kyc", "bank", "refund", "verify", "loan", "update", "cashback", "bonus"]):
            flags.append("Financial/KYC lure keyword detected — scammers mimic banking or support apps to steal credentials.")

        if flags or any(k in lower_app for k in RISKY_APP_KEYWORDS):
            is_risky = True
            status = "MALICIOUS / HIGH-RISK APP WARNING"
            detail = "Do not install this app or grant Accessibility/SMS permissions. Only download banking or utility apps from official stores."
        else:
            is_risky = False
            status = "No Obvious Keyword Flags"
            detail = "Still verify the developer name, reviews, and requested permissions on Google Play / App Store before installing."

    return render_template(
        "scan_app.html",
        app_name=app_name,
        status=status,
        detail=detail,
        flags=flags,
        is_risky=is_risky,
        current_user=get_current_user(),
    )


@app.route("/report", methods=["GET", "POST"])
def report():
    current_user = get_current_user()
    if not current_user:
        return redirect(url_for("login"))

    submitted = False
    if request.method == "POST":
        sender = request.form.get("sender", "").strip()
        details = request.form.get("details", "").strip()
        if sender and details:
            save_report(sender, details, current_user)
            submitted = True

    is_builder = request.args.get("key") == BUILDER_KEY
    reports = load_json(REPORTS_FILE, []) if is_builder else []
    return render_template(
        "report.html",
        submitted=submitted,
        reports=reports,
        is_builder=is_builder,
        current_user=current_user,
    )


@app.route("/builder")
def builder():
    is_builder = request.args.get("key") == BUILDER_KEY
    reports = load_json(REPORTS_FILE, []) if is_builder else []
    return render_template(
        "report.html",
        submitted=False,
        reports=reports,
        is_builder=is_builder,
        current_user=get_current_user(),
    )


@app.route("/safety")
def safety():
    return render_template("safety.html", current_user=get_current_user())


if __name__ == "__main__":
    app.run(debug=True)