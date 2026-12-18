import joblib

model = joblib.load("scam_model.joblib")


def detect_category(text):
    lower = text.lower()
    if any(k in lower for k in ["digital arrest", "cbi", "police", "narcotics", "warrant", "money laundering", "cyber cell", "aadhaar"]):
        return "Digital Arrest Scam"
    if any(k in lower for k in [".apk", "apk", "anydesk", "teamviewer", "remote access", "mod apk", "cracked", "install app"]):
        return "Malicious App / APK Scam"
    if any(k in lower for k in ["otp", "kyc", "bank", "cvv", "pin", "link", "lottery", "prize", "blocked", "electricity"]):
        return "Phishing / Financial Scam"
    return "General Scam"


def predict_message(text):
    clean_text = (text or "").strip()
    if not clean_text:
        return {
            "is_scam": False,
            "status": "Empty Message",
            "category": "None",
            "confidence": 0.0
        }

    pred = int(model.predict([clean_text])[0])
    probs = model.predict_proba([clean_text])[0]
    confidence = round(float(max(probs)) * 100, 1)

    if pred == 1:
        category = detect_category(clean_text)
        status = f"Scam Alert — {category}"
    else:
        category = "Safe"
        status = "Looks Safe"

    return {
        "is_scam": bool(pred == 1),
        "status": status,
        "category": category,
        "confidence": confidence
    }