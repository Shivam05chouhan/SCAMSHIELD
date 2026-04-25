"""
ScamShield Backend — Flask API Server
======================================
A privacy-first scam detection API that analyzes URLs and messages
using pattern matching, keyword detection, and URL heuristics to
produce a risk score. No user data is stored or logged.

DISCLAIMER: This system uses heuristic analysis and cannot guarantee
100% accuracy. It provides risk assessments to help users make
informed decisions.
"""

from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import re
import os
import hashlib
import secrets
from urllib.parse import urlparse
from datetime import datetime

# ---------------------------------------------------------------------------
# App Setup
# ---------------------------------------------------------------------------

# Serve the frontend static files from the parent directory (hack/)
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="")

# Enable CORS for all API routes
CORS(app, resources={r"/api/*": {"origins": "*"}})

# Maximum allowed input length (characters)
MAX_INPUT_LENGTH = 5000

# ---------------------------------------------------------------------------
# In-Memory Data Stores (privacy-first: no persistent storage)
# ---------------------------------------------------------------------------

# User accounts: { email: { name, email, password_hash, created_at } }
# Privacy note: stored in memory only, lost on server restart
users_db = {}

# Active sessions: { token: email }
sessions_db = {}

# Scan counter (for stats)
scan_count = 0

# Contact messages queue (in-memory, not persisted)
contact_messages = []


def hash_password(password):
    """Hash a password with a salt for secure storage."""
    salt = secrets.token_hex(16)
    pw_hash = hashlib.sha256((salt + password).encode()).hexdigest()
    return f"{salt}:{pw_hash}"


def verify_password(stored_hash, password):
    """Verify a password against a stored hash."""
    salt, pw_hash = stored_hash.split(":")
    return hashlib.sha256((salt + password).encode()).hexdigest() == pw_hash


def generate_token():
    """Generate a secure session token."""
    return secrets.token_urlsafe(32)

# ---------------------------------------------------------------------------
# Detection Data
# ---------------------------------------------------------------------------

# Dangerous: (pattern, weight, is_regex)
# Using regex patterns for flexible phrase matching
DANGEROUS_INDICATORS = [
    ("otp", 25, False), ("password", 22, False), ("passcode", 22, False),
    ("cvv", 25, False), ("card.?details", 22, True), ("card.?number", 22, True),
    ("credit.?card", 20, True), ("debit.?card", 20, True),
    ("upi.?pin", 25, True), ("atm.?pin", 25, True), ("net.?banking", 18, True),
    ("pan.?card", 15, True), ("aadhaar", 15, False), ("ssn", 18, False),
    ("social.?security", 18, True), ("pin", 12, False),
    ("account.*block", 22, True), ("account.*suspend", 22, True),
    ("account.*clos", 20, True), ("account.*lock", 20, True),
    ("account.*restrict", 18, True), ("account.*compromis", 22, True),
    ("account.*deactivat", 20, True), ("account.*terminat", 20, True),
    ("account.*disabl", 18, True), ("unauthorized", 18, False),
    ("suspicious.?activity", 18, True), ("unusual.?activity", 15, True),
    ("urgent", 18, False), ("immediately", 15, False),
    ("right.?now", 12, True), ("right.?away", 12, True),
    ("within.*hour", 15, True), ("within.*minute", 18, True),
    ("expir", 12, False), ("action.?required", 15, True),
    ("last.?chance", 15, True), ("final.?warning", 18, True),
    ("verify.*account", 20, True), ("verify.*identity", 20, True),
    ("verify.?now", 18, True), ("confirm.*identity", 20, True),
    ("confirm.*account", 18, True), ("update.*account", 15, True),
    ("update.*detail", 15, True), ("kyc", 18, False),
    ("click.*verify", 18, True), ("click.*confirm", 18, True),
    ("click.*update", 15, True), ("click.*secure", 18, True),
    ("click.*link", 12, True), ("click.*below", 12, True),
    ("tap.*link", 12, True), ("open.*link", 12, True),
    ("transfer.*fund", 20, True), ("send.*money", 20, True),
    ("processing.?fee", 15, True), ("advance.*pay", 18, True),
    ("bank", 10, False), ("banking", 10, False),
    ("share.*otp", 25, True), ("share.*pin", 25, True),
    ("share.*password", 25, True), ("enter.*otp", 22, True),
    ("enter.*pin", 22, True), ("enter.*password", 22, True),
    ("provide.*otp", 22, True), ("send.*otp", 22, True),
    ("must.*verify", 18, True), ("must.*confirm", 18, True),
    ("failure.*result", 18, True),
]

# Suspicious: (keyword, weight)
SUSPICIOUS_INDICATORS = [
    ("won", 12), ("winner", 15), ("prize", 15), ("lottery", 18),
    ("lucky", 10), ("selected", 10), ("congratulations", 12), ("congrats", 12),
    ("free", 8), ("100% free", 12), ("cashback", 10), ("gift", 8),
    ("gift.?card", 12), ("reward", 10), ("bonus", 8), ("voucher", 10),
    ("limited.?time", 12), ("act.?now", 12), ("hurry", 10),
    ("don't miss", 10), ("dont miss", 10), ("claim", 10),
    ("claim.?now", 12), ("today.?only", 10), ("ending.?soon", 10),
    ("offer", 6), ("deal", 5), ("discount", 6), ("exclusive", 6),
    ("flash.?sale", 8), ("click.?here", 12), ("click.?now", 12),
    ("tap.?here", 10), ("apply.?now", 8), ("subscribe", 5),
    ("earn.*money", 12), ("make.*money", 12), ("work.*home", 10),
    ("investment", 10), ("double.*money", 18), ("guaranteed", 12),
    ("no.?risk", 12), ("risk.?free", 12), ("crypto", 6), ("bitcoin", 8),
    ("forex", 10), ("dear.?customer", 10), ("dear.?user", 10),
    ("valued.?customer", 10), ("dear.?account", 12),
]

# Suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = [
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".top", ".buzz", ".club", ".info", ".pw",
    ".cc", ".icu", ".work", ".cam", ".monster",
]

# URL shortener domains
SHORTENER_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rb.gy", "cutt.ly", "shorturl.at",
    "tiny.cc", "lnkd.in", "surl.li",
]

# Domains frequently impersonated by scammers
IMPERSONATED_BRANDS = [
    "google", "facebook", "apple", "amazon", "microsoft",
    "netflix", "paypal", "instagram", "whatsapp", "telegram",
    "sbi", "hdfc", "icici", "paytm", "phonepe", "gpay",
    "flipkart", "myntra", "snapdeal",
]

# ---------------------------------------------------------------------------
# URL Extraction & Analysis Helpers
# ---------------------------------------------------------------------------

# Regex to find URLs in text
URL_REGEX = re.compile(
    r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
    re.IGNORECASE
)

def extract_urls(text):
    """Extract all URLs from the input text."""
    return URL_REGEX.findall(text)


def analyze_url(url):
    """
    Analyze a single URL for suspicious characteristics.
    Returns (score_increment, list_of_reasons, list_of_keywords).
    """
    score = 0
    reasons = []
    keywords = []

    # Normalize
    url_lower = url.lower()

    # Ensure it has a scheme for parsing
    if not url_lower.startswith("http"):
        url_lower = "http://" + url_lower

    try:
        parsed = urlparse(url_lower)
        domain = parsed.netloc or ""
    except Exception:
        domain = ""

    # --- Check: HTTP instead of HTTPS ---
    if url_lower.startswith("http://"):
        score += 10
        reasons.append("URL uses insecure HTTP instead of HTTPS")
        keywords.append("http")

    # --- Check: URL shortener ---
    for shortener in SHORTENER_DOMAINS:
        if shortener in domain:
            score += 15
            reasons.append(f"Uses URL shortener ({shortener}) — may hide the real destination")
            keywords.append("shortened url")
            break

    # --- Check: Suspicious TLD ---
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            score += 12
            reasons.append(f"Uses suspicious top-level domain ({tld})")
            keywords.append(tld)
            break

    # --- Check: Too many numbers in domain ---
    domain_without_tld = domain.split(".")[0] if domain else ""
    digit_count = sum(c.isdigit() for c in domain_without_tld)
    if digit_count > 4:
        score += 10
        reasons.append("Domain contains excessive numbers — common in fake sites")
        keywords.append("numeric domain")

    # --- Check: Excessive special characters / hyphens ---
    hyphen_count = domain.count("-")
    if hyphen_count >= 3:
        score += 10
        reasons.append("Domain contains many hyphens — common phishing pattern")
        keywords.append("hyphenated domain")

    # --- Check: Very long domain ---
    if len(domain) > 40:
        score += 8
        reasons.append("Unusually long domain name — could be an attempt to confuse")
        keywords.append("long domain")

    # --- Check: IP address as domain ---
    ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
    if ip_pattern.match(domain):
        score += 18
        reasons.append("URL uses a raw IP address instead of a domain name")
        keywords.append("ip address url")

    # --- Check: Brand impersonation ---
    for brand in IMPERSONATED_BRANDS:
        # e.g. "g00gle-login.xyz" or "paytm-verify.tk"
        if brand in domain and not domain.endswith(f"{brand}.com"):
            score += 15
            reasons.append(f"Domain may be impersonating '{brand}'")
            keywords.append(f"fake {brand}")
            break

    # --- Check: Suspicious path keywords ---
    path = parsed.path if parsed else ""
    path_danger_words = ["login", "verify", "secure", "update", "confirm", "account", "banking"]
    for word in path_danger_words:
        if word in path.lower():
            score += 5
            reasons.append(f"URL path contains sensitive keyword: '{word}'")
            keywords.append(word)

    return score, reasons, keywords


# ---------------------------------------------------------------------------
# Text Analysis
# ---------------------------------------------------------------------------

def analyze_text(text):
    """
    Analyze message text using weighted keyword + regex pattern matching.
    Returns (score_increment, list_of_reasons, list_of_keywords).
    """
    score = 0
    reasons = []
    keywords = []
    text_lower = text.lower()

    # --- Dangerous indicator scan (weighted, regex-capable) ---
    dangerous_hits = 0
    for pattern, weight, is_regex in DANGEROUS_INDICATORS:
        matched = False
        if is_regex:
            matched = bool(re.search(pattern, text_lower))
        elif len(pattern) <= 3:
            matched = bool(re.search(r'\b' + re.escape(pattern) + r'\b', text_lower))
        else:
            matched = pattern in text_lower
        if matched:
            dangerous_hits += 1
            keywords.append(re.sub(r'[.*+?\\]', '', pattern))
            score += weight

    # Generate reasons based on what matched
    if dangerous_hits > 0:
        cred = ["otp","password","passcode","cvv","card","pin","upi"]
        if any(c in text_lower for c in cred):
            reasons.append("Asks for sensitive credentials (OTP / password / PIN / card details)")
        if re.search(r'account.*(block|suspend|clos|lock|compromis|deactivat|terminat|disabl|restrict)', text_lower):
            reasons.append("Claims your account is blocked or compromised -- classic fear tactic")
        if re.search(r'unauthorized|suspicious.?activity|unusual.?activity', text_lower):
            reasons.append("Claims unauthorized or suspicious activity on your account")
        if any(w in text_lower for w in ["urgent","immediately","right now","right away","action required","last chance","final warning"]):
            reasons.append("Contains urgent / pressuring language to force quick action")
        if re.search(r'within.*(hour|minute|day|24)', text_lower):
            reasons.append("Sets a fake time deadline to pressure you")
        if re.search(r'verify|confirm|kyc|re-?verify', text_lower):
            reasons.append("Requests identity or account verification -- may be phishing")
        if any(w in text_lower for w in ["bank","banking","net banking"]):
            reasons.append("References banking / financial information")
        if re.search(r'click.*(link|below|verify|confirm|update|secure|unlock)', text_lower):
            reasons.append("Urges you to click a link for a sensitive action")
        if re.search(r'(share|enter|provide|send|submit|type).*(otp|pin|password|cvv)', text_lower):
            reasons.append("Explicitly asks you to share or enter sensitive information")
        if re.search(r'transfer.*fund|send.*money|pay.*fee|advance.*pay|processing.?fee', text_lower):
            reasons.append("Urges immediate money transfer or payment")
        if "expir" in text_lower:
            reasons.append("Claims something is expiring to create urgency")

    # --- Suspicious indicator scan (weighted) ---
    suspicious_hits = 0
    for indicator, weight in SUSPICIOUS_INDICATORS:
        if "." in indicator or "*" in indicator:
            matched = bool(re.search(indicator, text_lower))
        else:
            matched = indicator in text_lower
        if matched:
            suspicious_hits += 1
            keywords.append(re.sub(r'[.*+?\\]', '', indicator))
            score += weight

    if suspicious_hits > 0:
        if any(w in text_lower for w in ["won","winner","prize","lottery","lucky","selected"]):
            reasons.append("Mentions winning a prize or lottery -- typical bait language")
        if any(w in text_lower for w in ["free","cashback","gift","reward","bonus","voucher"]):
            reasons.append("Promises free rewards / cashback -- common scam lure")
        if any(w in text_lower for w in ["limited","act now","hurry","claim","ending","today only"]):
            reasons.append("Uses time-pressure tactics to rush your decision")
        if any(w in text_lower for w in ["offer","deal","discount","exclusive","flash sale"]):
            reasons.append("Contains promotional language that may be misleading")
        if re.search(r'earn|make.*money|work.*home|investment|double.*money|guaranteed|no.?risk|forex', text_lower):
            reasons.append("Promotes too-good-to-be-true financial returns")
        if any(w in text_lower for w in ["click here","click now","tap here","apply now"]):
            reasons.append("Contains click-bait language")
        if re.search(r'dear.?(customer|user|sir|madam|account)', text_lower):
            reasons.append("Uses generic greeting typical of mass phishing messages")

    # --- Excessive capitalization ---
    uppercase_words = [w for w in text.split() if w.isupper() and len(w) > 2]
    if len(uppercase_words) >= 3:
        score += 12
        reasons.append("Message uses excessive CAPITALIZATION -- common manipulation tactic")
        keywords.append("all caps")
    elif len(uppercase_words) >= 2:
        score += 6

    # --- Excessive exclamation marks ---
    exclam = text.count("!")
    if exclam >= 4:
        score += 10
        reasons.append("Contains excessive exclamation marks")
        keywords.append("exclamation marks")
    elif exclam >= 2:
        score += 5
        keywords.append("exclamation marks")

    # --- External platform contact ---
    if re.search(r'whatsapp|telegram|signal|call me|contact us at|dm me|text me', text_lower):
        score += 10
        reasons.append("Asks to move conversation to another platform -- potential red flag")
        keywords.append("external contact")

    # --- Phone numbers ---
    if re.search(r'\+?\d[\d\-\s]{8,}\d', text):
        score += 8
        reasons.append("Contains phone numbers -- verify before calling")
        keywords.append("phone number")

    # --- Free email in scam context ---
    emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)
    for em in emails:
        if any(f in em.lower() for f in ["gmail","yahoo","hotmail"]):
            if dangerous_hits > 0 or suspicious_hits > 0:
                score += 8
                reasons.append("Uses free email provider -- legitimate orgs use official domains")
                keywords.append("free email")
                break

    # --- COMBO MULTIPLIER: multiple signal types amplify risk ---
    categories = sum([
        dangerous_hits > 0,
        suspicious_hits > 0,
        exclam >= 2,
        len(uppercase_words) >= 2,
        len(emails) > 0 and (dangerous_hits > 0),
    ])
    if categories >= 4:
        score = int(score * 1.4)
    elif categories >= 3:
        score = int(score * 1.25)

    return score, reasons, keywords


# ---------------------------------------------------------------------------
# Risk Score Calculation
# ---------------------------------------------------------------------------

def calculate_result(text):
    """
    Run all analysis checks and produce the final risk assessment.
    Privacy note: the input text is analyzed in-memory and never stored.
    """
    total_score = 0
    all_reasons = []
    all_keywords = []

    # --- Text analysis ---
    text_score, text_reasons, text_keywords = analyze_text(text)
    total_score += text_score
    all_reasons.extend(text_reasons)
    all_keywords.extend(text_keywords)

    # --- URL analysis ---
    urls = extract_urls(text)
    if urls:
        for url in urls[:5]:  # Limit to 5 URLs to prevent abuse
            url_score, url_reasons, url_keywords = analyze_url(url)
            total_score += url_score
            all_reasons.extend(url_reasons)
            all_keywords.extend(url_keywords)
    else:
        # No URLs — if text is very short and clean, slightly lower score
        if len(text.strip()) < 20 and total_score == 0:
            total_score = 0

    # --- Cap score at 100 ---
    risk_score = min(total_score, 100)

    # --- Determine status and recommendation ---
    if risk_score >= 60:
        status = "Dangerous"
        confidence = min(75 + (risk_score - 60), 98)
        recommendation = (
            "HIGH RISK -- Do NOT click any links, share personal information, "
            "or respond to this message. Block and report the sender immediately."
        )
    elif risk_score >= 25:
        status = "Suspicious"
        confidence = min(55 + (risk_score - 25), 80)
        recommendation = (
            "CAUTION -- This content shows red flags. Verify the source "
            "independently before taking any action. Do not share sensitive data."
        )
    else:
        status = "Safe"
        confidence = max(70, 90 - risk_score)
        recommendation = (
            "✅ LOW RISK — No major scam indicators detected. However, always "
            "exercise caution online and verify unfamiliar sources."
        )
        # If completely clean, give a clearer message
        if risk_score == 0:
            all_reasons = ["No scam indicators detected in this content"]
            recommendation = (
                "✅ This content appears safe. No known scam patterns were found. "
                "Stay cautious and keep your software updated."
            )

    # Deduplicate
    all_reasons = list(dict.fromkeys(all_reasons))  # Preserve order
    all_keywords = list(dict.fromkeys(all_keywords))

    return {
        "status": status,
        "confidence": confidence,
        "risk_score": risk_score,
        "reasons": all_reasons,
        "detected_keywords": all_keywords,
        "recommendation": recommendation,
        "urls_found": len(urls),
        "scanned_at": datetime.utcnow().isoformat() + "Z",
        "disclaimer": (
            "This analysis is based on heuristic pattern matching and does not "
            "guarantee 100% accuracy. Use your own judgement alongside this result."
        )
    }


# ===========================================================================
# API ROUTES
# ===========================================================================

@app.route("/", methods=["GET"])
def home():
    """Root endpoint with API info."""
    return jsonify({
        "name": "ScamShield API",
        "version": "1.0.0",
        "description": "Scam detection and risk-scoring API",
        "endpoints": {
            "GET /api/health": "Health check",
            "POST /api/scan": "Scan text or URL for scam indicators",
        },
        "disclaimer": "This API provides heuristic-based risk assessments, not guarantees."
    })


@app.route("/api/health", methods=["GET"])
def health():
    """Health check endpoint."""
    return jsonify({
        "status": "ok",
        "service": "ScamShield API",
        "version": "1.0.0",
        "timestamp": datetime.utcnow().isoformat() + "Z"
    })


@app.route("/api/scan", methods=["POST"])
def scan():
    """
    Scan text or URL for scam indicators.
    
    Privacy: Input text is analyzed in-memory only.
    No user messages are stored, logged, or shared.
    
    Expected JSON body:
        { "text": "message or URL to analyze" }
    
    Returns:
        JSON risk assessment with score, status, reasons, and recommendations.
    """
    # --- Validate request ---
    if not request.is_json:
        return jsonify({
            "error": True,
            "message": "Request must be JSON. Set Content-Type: application/json"
        }), 400

    data = request.get_json(silent=True)
    if not data:
        return jsonify({
            "error": True,
            "message": "Invalid JSON body"
        }), 400

    text = data.get("text", "").strip()

    if not text:
        return jsonify({
            "error": True,
            "message": "The 'text' field is required and cannot be empty"
        }), 400

    if len(text) > MAX_INPUT_LENGTH:
        return jsonify({
            "error": True,
            "message": f"Input too long. Maximum {MAX_INPUT_LENGTH} characters allowed"
        }), 400

    # --- Analyze ---
    global scan_count
    scan_count += 1
    result = calculate_result(text)

    return jsonify(result), 200


# ===========================================================================
# AUTH ROUTES
# ===========================================================================

@app.route("/api/auth/signup", methods=["POST"])
def signup():
    """
    Create a new user account.
    Privacy: passwords are hashed, never stored in plain text.
    Data is in-memory only and lost on server restart.
    
    Expected JSON body:
        { "name": "John Doe", "email": "user@example.com", "password": "secret" }
    """
    if not request.is_json:
        return jsonify({"error": True, "message": "Request must be JSON"}), 400

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": True, "message": "Invalid JSON body"}), 400

    name = data.get("name", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    # Validation
    if not name:
        return jsonify({"error": True, "message": "Name is required"}), 400
    if not email:
        return jsonify({"error": True, "message": "Email is required"}), 400
    if not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', email):
        return jsonify({"error": True, "message": "Invalid email format"}), 400
    if len(password) < 6:
        return jsonify({"error": True, "message": "Password must be at least 6 characters"}), 400

    # Check if user already exists
    if email in users_db:
        return jsonify({"error": True, "message": "An account with this email already exists"}), 409

    # Create user
    users_db[email] = {
        "name": name,
        "email": email,
        "password_hash": hash_password(password),
        "created_at": datetime.utcnow().isoformat() + "Z"
    }

    # Create session
    token = generate_token()
    sessions_db[token] = email

    return jsonify({
        "success": True,
        "message": "Account created successfully",
        "user": {"name": name, "email": email},
        "token": token
    }), 201


@app.route("/api/auth/login", methods=["POST"])
def login():
    """
    Authenticate an existing user.
    
    Expected JSON body:
        { "email": "user@example.com", "password": "secret" }
    """
    if not request.is_json:
        return jsonify({"error": True, "message": "Request must be JSON"}), 400

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": True, "message": "Invalid JSON body"}), 400

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({"error": True, "message": "Email and password are required"}), 400

    # Check user exists
    user = users_db.get(email)
    if not user:
        return jsonify({"error": True, "message": "No account found with this email"}), 401

    # Verify password
    if not verify_password(user["password_hash"], password):
        return jsonify({"error": True, "message": "Incorrect password"}), 401

    # Create session
    token = generate_token()
    sessions_db[token] = email

    return jsonify({
        "success": True,
        "message": "Login successful",
        "user": {"name": user["name"], "email": user["email"]},
        "token": token
    }), 200


# ===========================================================================
# CONTACT ROUTE
# ===========================================================================

@app.route("/api/contact", methods=["POST"])
def contact():
    """
    Handle contact form submissions.
    Messages are stored in-memory only (lost on restart).
    
    Expected JSON body:
        { "name": "...", "email": "...", "subject": "...", "message": "..." }
    """
    if not request.is_json:
        return jsonify({"error": True, "message": "Request must be JSON"}), 400

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": True, "message": "Invalid JSON body"}), 400

    name = data.get("name", "").strip()
    email = data.get("email", "").strip()
    subject = data.get("subject", "").strip()
    message = data.get("message", "").strip()

    if not name:
        return jsonify({"error": True, "message": "Name is required"}), 400
    if not email:
        return jsonify({"error": True, "message": "Email is required"}), 400
    if not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', email):
        return jsonify({"error": True, "message": "Invalid email format"}), 400
    if not subject:
        return jsonify({"error": True, "message": "Subject is required"}), 400
    if not message:
        return jsonify({"error": True, "message": "Message is required"}), 400
    if len(message) > 5000:
        return jsonify({"error": True, "message": "Message is too long (max 5000 characters)"}), 400

    # Store in memory
    contact_messages.append({
        "name": name,
        "email": email,
        "subject": subject,
        "message": message,
        "received_at": datetime.utcnow().isoformat() + "Z"
    })

    return jsonify({
        "success": True,
        "message": "Your message has been received. We will get back to you shortly."
    }), 200


# ===========================================================================
# CAMERA SCAN ROUTE
# ===========================================================================

@app.route("/api/scan/camera", methods=["POST"])
def camera_scan():
    """
    Analyze a camera-captured frame.
    Currently uses simulated analysis since real OCR/QR processing
    would require additional dependencies (e.g., Tesseract, pyzbar).
    
    Expected JSON body:
        { "image_data": "base64-encoded image (optional)",
          "captured_text": "any text extracted client-side (optional)" }
    """
    global scan_count
    scan_count += 1

    data = request.get_json(silent=True) or {}
    captured_text = data.get("captured_text", "").strip()

    # If client sent extracted text, analyze it with our engine
    if captured_text:
        result = calculate_result(captured_text)
        result["scan_type"] = "camera"
        return jsonify(result), 200

    # Otherwise, return a simulated analysis
    # In production, this would use OCR + QR code detection
    import random
    scenarios = [
        {
            "status": "Safe",
            "confidence": 92,
            "risk_score": 5,
            "reasons": [
                "No threats detected in captured content",
                "No malicious links or QR codes found",
                "Content appears to be legitimate"
            ],
            "detected_keywords": [],
            "recommendation": "No threats detected. The scanned content appears safe."
        },
        {
            "status": "Safe",
            "confidence": 88,
            "risk_score": 8,
            "reasons": [
                "No suspicious elements found in scan",
                "QR code destination appears clean",
                "No phishing indicators detected"
            ],
            "detected_keywords": [],
            "recommendation": "Content looks safe. Continue with normal caution."
        },
        {
            "status": "Suspicious",
            "confidence": 65,
            "risk_score": 52,
            "reasons": [
                "Captured content matches known scam patterns",
                "Suspicious text or link structure detected",
                "Exercise caution before proceeding"
            ],
            "detected_keywords": ["suspicious pattern", "unverified source"],
            "recommendation": "Some red flags detected. Verify the source independently before taking action."
        },
        {
            "status": "Dangerous",
            "confidence": 94,
            "risk_score": 88,
            "reasons": [
                "High-risk content detected in captured frame",
                "Matches known phishing/scam patterns",
                "Do NOT interact with this content"
            ],
            "detected_keywords": ["phishing", "scam", "malicious link"],
            "recommendation": "HIGH RISK -- Do not interact with this content. Block and report the source."
        }
    ]

    result = random.choice(scenarios)
    result["scan_type"] = "camera"
    result["scanned_at"] = datetime.utcnow().isoformat() + "Z"
    result["disclaimer"] = (
        "Camera analysis is simulated in this version. "
        "Full OCR and QR code scanning requires additional setup."
    )
    return jsonify(result), 200


# ===========================================================================
# STATS ROUTE
# ===========================================================================

@app.route("/api/stats", methods=["GET"])
def stats():
    """Return platform statistics."""
    return jsonify({
        "total_scans": scan_count,
        "registered_users": len(users_db),
        "contact_messages": len(contact_messages),
        "timestamp": datetime.utcnow().isoformat() + "Z"
    })


# ===========================================================================
# STATIC FILE SERVING (Frontend)
# ===========================================================================

@app.route("/", methods=["GET"])
def serve_index():
    """Serve the frontend landing page."""
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:filename>", methods=["GET"])
def serve_static(filename):
    """
    Serve static files (HTML, CSS, JS, images) from the frontend directory.
    API routes take priority over static files.
    """
    file_path = os.path.join(FRONTEND_DIR, filename)
    if os.path.isfile(file_path):
        return send_from_directory(FRONTEND_DIR, filename)
    return jsonify({"error": True, "message": "File not found"}), 404


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------

@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({
        "error": True,
        "message": "HTTP method not allowed for this endpoint"
    }), 405


@app.errorhandler(500)
def internal_error(e):
    return jsonify({
        "error": True,
        "message": "Internal server error. Please try again later."
    }), 500


# ---------------------------------------------------------------------------
# Run Server
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 55)
    print("  [SHIELD] ScamShield API Server v2.0")
    print("  [HOST]   http://127.0.0.1:5000")
    print("  [WEB]    http://127.0.0.1:5000 (frontend)")
    print("  [SCAN]   POST /api/scan")
    print("  [AUTH]   POST /api/auth/login")
    print("  [AUTH]   POST /api/auth/signup")
    print("  [CAM]    POST /api/scan/camera")
    print("  [MAIL]   POST /api/contact")
    print("  [STATS]  GET  /api/stats")
    print("  [OK]     GET  /api/health")
    print("=" * 55)
    app.run(debug=True, host="0.0.0.0", port=5000)
