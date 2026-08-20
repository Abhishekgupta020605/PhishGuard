
from pathlib import Path

# PhishGuard project generator
BASE = Path(__file__).parent

files = {
    "app.py": r'''from flask import Flask, render_template, request, jsonify
from scanner.url_scanner import scan_url
from scanner.email_scanner import scan_email

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan-url", methods=["POST"])
def scan_url_route():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()

    if not url:
        return jsonify({
            "success": False,
            "message": "Please enter a URL."
        }), 400

    result = scan_url(url)

    return jsonify({
        "success": True,
        "result": result
    })


@app.route("/scan-email", methods=["POST"])
def scan_email_route():
    data = request.get_json(silent=True) or {}
    email_text = data.get("email", "").strip()

    if not email_text:
        return jsonify({
            "success": False,
            "message": "Please enter email text."
        }), 400

    result = scan_email(email_text)

    return jsonify({
        "success": True,
        "result": result
    })


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
''',

    "requirements.txt": r'''Flask
requests
''',

    "scanner/__init__.py": r'''# PhishGuard scanner package
''',

    "scanner/url_scanner.py": r'''import re
from urllib.parse import urlparse


SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "verification",
    "account",
    "secure",
    "security",
    "update",
    "confirm",
    "password",
    "wallet",
    "bank",
    "payment",
    "signin",
    "free",
    "bonus",
    "claim",
    "urgent",
]


def scan_url(url):
    original_url = url

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()

    score = 0
    reasons = []

    # HTTPS check
    if parsed.scheme != "https":
        score += 15
        reasons.append("Website is not using HTTPS.")

    # IP address check
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain.split(":")[0]):
        score += 30
        reasons.append("URL uses an IP address instead of a normal domain.")

    # @ symbol
    if "@" in url:
        score += 25
        reasons.append("URL contains an @ symbol, which can be used to hide the real destination.")

    # Very long URL
    if len(url) > 100:
        score += 10
        reasons.append("URL is unusually long.")

    # Hyphen-heavy domain
    if domain.count("-") >= 3:
        score += 15
        reasons.append("Domain contains many hyphens.")

    # Suspicious keywords
    found_words = []

    for word in SUSPICIOUS_WORDS:
        if word in domain or word in path:
            found_words.append(word)

    if found_words:
        score += min(25, len(found_words) * 5)
        reasons.append(
            "Suspicious keywords detected: " + ", ".join(found_words)
        )

    # Punycode
    if "xn--" in domain:
        score += 25
        reasons.append("Domain contains punycode, which can be used in look-alike domains.")

    # Normalize
    score = min(score, 100)

    if score >= 70:
        threat = "PHISHING"
        level = "HIGH"
    elif score >= 40:
        threat = "SUSPICIOUS"
        level = "MEDIUM"
    else:
        threat = "LIKELY SAFE"
        level = "LOW"

    if not reasons:
        reasons.append("No major phishing indicators were detected by the basic scanner.")

    return {
        "url": original_url,
        "normalized_url": url,
        "domain": domain,
        "risk_score": score,
        "threat": threat,
        "level": level,
        "reasons": reasons,
    }
''',

    "scanner/email_scanner.py": r'''import re


SUSPICIOUS_WORDS = [
    "urgent",
    "verify",
    "verification",
    "account suspended",
    "account blocked",
    "click here",
    "password",
    "otp",
    "one time password",
    "bank",
    "payment",
    "refund",
    "prize",
    "winner",
    "claim",
    "limited time",
    "confirm your account",
]


def scan_email(email_text):
    text = email_text.lower()

    score = 0
    reasons = []

    # Suspicious phrases
    found = []

    for word in SUSPICIOUS_WORDS:
        if word in text:
            found.append(word)

    if found:
        score += min(45, len(found) * 7)
        reasons.append(
            "Suspicious phrases detected: " + ", ".join(found)
        )

    # URLs
    urls = re.findall(r"https?://[^\s]+", email_text)

    if urls:
        score += min(30, len(urls) * 10)
        reasons.append(f"{len(urls)} link(s) found in the message.")

    # Email asking for OTP/password
    if "otp" in text or "one time password" in text:
        score += 15
        reasons.append("Message appears to request or mention an OTP.")

    if "password" in text:
        score += 15
        reasons.append("Message mentions a password.")

    # Urgency
    urgency_words = ["urgent", "immediately", "now", "within 24 hours"]

    if any(word in text for word in urgency_words):
        score += 10
        reasons.append("Urgency or pressure language detected.")

    score = min(score, 100)

    if score >= 70:
        threat = "PHISHING"
        level = "HIGH"
    elif score >= 40:
        threat = "SUSPICIOUS"
        level = "MEDIUM"
    else:
        threat = "LIKELY SAFE"
        level = "LOW"

    if not reasons:
        reasons.append("No major phishing indicators were detected by the basic email scanner.")

    return {
        "risk_score": score,
        "threat": threat,
        "level": level,
        "urls_found": urls,
        "reasons": reasons,
    }
''',

    "database/__init__.py": r'''# Database package
''',

    "database/database.py": r'''# Database module reserved for scan history.
# SQLite/SQLAlchemy can be added in the next phase.
''',

    "templates/index.html": r'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>PhishGuard | Phishing Detection</title>

    <link rel="stylesheet"
          href="{{ url_for('static', filename='css/style.css') }}">
</head>

<body>

<header class="navbar">
    <div class="logo">
        🛡️ PhishGuard
    </div>

    <nav>
        <a href="#url-scanner">URL Scanner</a>
        <a href="#email-scanner">Email Scanner</a>
    </nav>
</header>


<main>

<section class="hero">

    <div class="badge">
        🛡️ CYBER SECURITY PROTECTION
    </div>

    <h1>
        Detect Phishing
        <span>Before You Click</span>
    </h1>

    <p>
        Check suspicious links and emails for common phishing indicators
        before sharing your password, OTP or personal information.
    </p>

</section>


<section class="scanner-card" id="url-scanner">

    <div class="section-title">
        <span>🔗</span>
        <div>
            <h2>URL Security Scanner</h2>
            <p>Paste a suspicious link below.</p>
        </div>
    </div>

    <div class="input-row">
        <input
            id="urlInput"
            type="text"
            placeholder="https://example.com/login"
        >

        <button id="scanUrlBtn">
            🔍 Check URL
        </button>
    </div>

    <div id="urlLoading" class="loading hidden">
        Analyzing URL...
    </div>

    <div id="urlResult"></div>

</section>


<section class="scanner-card" id="email-scanner">

    <div class="section-title">
        <span>📧</span>
        <div>
            <h2>Email Phishing Scanner</h2>
            <p>Paste suspicious email content below.</p>
        </div>
    </div>

    <textarea
        id="emailInput"
        placeholder="Paste suspicious email/message here..."
    ></textarea>

    <button id="scanEmailBtn">
        📧 Analyze Email
    </button>

    <div id="emailLoading" class="loading hidden">
        Analyzing email...
    </div>

    <div id="emailResult"></div>

</section>


<section class="features">

    <div class="feature">
        <div>🔍</div>
        <h3>URL Analysis</h3>
        <p>Detect suspicious URL patterns and phishing indicators.</p>
    </div>

    <div class="feature">
        <div>📧</div>
        <h3>Email Analysis</h3>
        <p>Analyze suspicious phrases, links and social-engineering signals.</p>
    </div>

    <div class="feature">
        <div>⚠️</div>
        <h3>Risk Score</h3>
        <p>Get a simple 0–100 risk score and explanation.</p>
    </div>

</section>

</main>


<footer>
    <p>PhishGuard © 2026 | Cybersecurity Awareness Project</p>
</footer>


<script src="{{ url_for('static', filename='js/main.js') }}"></script>

</body>
</html>
''',

    "static/css/style.css": r'''* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    font-family: Arial, Helvetica, sans-serif;
    background: #07111f;
    color: #eaf2ff;
    min-height: 100vh;
}

.navbar {
    height: 70px;
    padding: 0 7%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    border-bottom: 1px solid #1d3048;
    background: #081524;
}

.logo {
    font-size: 22px;
    font-weight: bold;
}

nav {
    display: flex;
    gap: 25px;
}

nav a {
    color: #b8c7d9;
    text-decoration: none;
}

nav a:hover {
    color: white;
}

main {
    width: min(1100px, 92%);
    margin: auto;
}

.hero {
    text-align: center;
    padding: 80px 20px 45px;
}

.badge {
    display: inline-block;
    padding: 8px 14px;
    border: 1px solid #284666;
    border-radius: 30px;
    color: #78b9ff;
    background: #0b1c30;
    font-size: 13px;
}

.hero h1 {
    font-size: clamp(40px, 7vw, 72px);
    margin: 25px 0 15px;
    line-height: 1.05;
}

.hero h1 span {
    display: block;
    color: #55a8ff;
}

.hero p {
    max-width: 720px;
    margin: auto;
    color: #9fb1c7;
    font-size: 18px;
    line-height: 1.6;
}

.scanner-card {
    background: #0b1929;
    border: 1px solid #1e344c;
    border-radius: 18px;
    padding: 30px;
    margin: 25px 0;
    box-shadow: 0 15px 50px rgba(0, 0, 0, 0.25);
}

.section-title {
    display: flex;
    align-items: center;
    gap: 15px;
    margin-bottom: 25px;
}

.section-title > span {
    font-size: 35px;
}

.section-title h2 {
    margin-bottom: 5px;
}

.section-title p {
    color: #8ea2ba;
}

.input-row {
    display: flex;
    gap: 12px;
}

input,
textarea {
    width: 100%;
    border: 1px solid #29445f;
    background: #07111f;
    color: white;
    border-radius: 10px;
    padding: 16px;
    outline: none;
    font-size: 16px;
}

input:focus,
textarea:focus {
    border-color: #55a8ff;
}

textarea {
    min-height: 180px;
    resize: vertical;
    margin-bottom: 15px;
}

button {
    border: none;
    border-radius: 10px;
    padding: 15px 22px;
    background: #1683ff;
    color: white;
    font-weight: bold;
    cursor: pointer;
    white-space: nowrap;
}

button:hover {
    background: #006bd6;
}

.loading {
    margin-top: 20px;
    color: #78b9ff;
}

.hidden {
    display: none;
}

.result {
    margin-top: 25px;
    padding: 25px;
    border-radius: 14px;
    background: #07111f;
    border: 1px solid #29445f;
}

.result h3 {
    margin-bottom: 15px;
}

.score {
    font-size: 42px;
    font-weight: bold;
    margin: 15px 0;
}

.high {
    color: #ff5d6c;
}

.medium {
    color: #ffc857;
}

.low {
    color: #45e08a;
}

.reasons {
    margin-top: 15px;
    padding-left: 20px;
    color: #c2cfdd;
}

.reasons li {
    margin: 8px 0;
}

.features {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 20px;
    margin: 30px 0 70px;
}

.feature {
    background: #0b1929;
    border: 1px solid #1e344c;
    padding: 25px;
    border-radius: 15px;
}

.feature div {
    font-size: 30px;
}

.feature h3 {
    margin: 15px 0 8px;
}

.feature p {
    color: #8ea2ba;
    line-height: 1.5;
}

footer {
    text-align: center;
    padding: 25px;
    border-top: 1px solid #1d3048;
    color: #71859b;
}

@media (max-width: 700px) {

    .navbar {
        padding: 0 4%;
    }

    nav {
        display: none;
    }

    .input-row {
        flex-direction: column;
    }

    .features {
        grid-template-columns: 1fr;
    }

    .scanner-card {
        padding: 20px;
    }
}
''',

    "static/js/main.js": r'''const urlInput = document.getElementById("urlInput");
const scanUrlBtn = document.getElementById("scanUrlBtn");
const urlResult = document.getElementById("urlResult");
const urlLoading = document.getElementById("urlLoading");

const emailInput = document.getElementById("emailInput");
const scanEmailBtn = document.getElementById("scanEmailBtn");
const emailResult = document.getElementById("emailResult");
const emailLoading = document.getElementById("emailLoading");


function getLevelClass(level) {
    if (level === "HIGH") return "high";
    if (level === "MEDIUM") return "medium";
    return "low";
}


function displayResult(result, container) {

    const levelClass = getLevelClass(result.level);

    const reasons = result.reasons
        .map(reason => `<li>${escapeHtml(reason)}</li>`)
        .join("");

    container.innerHTML = `
        <div class="result">
            <h3>Security Analysis</h3>

            <p>
                <strong>Threat:</strong>
                ${escapeHtml(result.threat)}
            </p>

            <div class="score ${levelClass}">
                ${result.risk_score}/100
            </div>

            <p>
                <strong>Risk Level:</strong>
                ${escapeHtml(result.level)}
            </p>

            <h4 style="margin-top:20px;">Why?</h4>

            <ul class="reasons">
                ${reasons}
            </ul>
        </div>
    `;
}


function escapeHtml(value) {
    return String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}


scanUrlBtn.addEventListener("click", async () => {

    const url = urlInput.value.trim();

    if (!url) {
        alert("Please enter a URL.");
        return;
    }

    urlLoading.classList.remove("hidden");
    urlResult.innerHTML = "";

    try {

        const response = await fetch("/scan-url", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!data.success) {
            throw new Error(data.message || "Scan failed.");
        }

        displayResult(data.result, urlResult);

    } catch (error) {

        urlResult.innerHTML = `
            <div class="result">
                <h3>⚠️ Error</h3>
                <p>${escapeHtml(error.message)}</p>
            </div>
        `;

    } finally {
        urlLoading.classList.add("hidden");
    }
});


scanEmailBtn.addEventListener("click", async () => {

    const email = emailInput.value.trim();

    if (!email) {
        alert("Please paste an email or message.");
        return;
    }

    emailLoading.classList.remove("hidden");
    emailResult.innerHTML = "";

    try {

        const response = await fetch("/scan-email", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ email })
        });

        const data = await response.json();

        if (!data.success) {
            throw new Error(data.message || "Scan failed.");
        }

        displayResult(data.result, emailResult);

    } catch (error) {

        emailResult.innerHTML = `
            <div class="result">
                <h3>⚠️ Error</h3>
                <p>${escapeHtml(error.message)}</p>
            </div>
        `;

    } finally {
        emailLoading.classList.add("hidden");
    }
});
''',

    "config.py": r'''class Config:
    SECRET_KEY = "phishguard-development-key"
''',
}


for relative_path, content in files.items():

    file_path = BASE / relative_path

    file_path.parent.mkdir(parents=True, exist_ok=True)

    file_path.write_text(
        content,
        encoding="utf-8"
    )

    print(f"[CREATED] {relative_path}")


print()
print("=" * 55)
print("       PHISHGUARD PROJECT CREATED SUCCESSFULLY")
print("=" * 55)
print()
print("Next commands:")
print("1. python -m pip install -r requirements.txt")
print("2. python app.py")
print()
print("Then open:")
print("http://127.0.0.1:5000")
print()