# 🛡️ ScamShield Backend

A Python Flask API that detects scams, phishing, and fraud in URLs and messages using heuristic pattern matching and risk scoring.

> **Disclaimer:** This system uses heuristic analysis and does **not** guarantee 100% accuracy. It provides risk assessments to help users make informed decisions.

---

## 📁 File Structure

```
scamshield-backend/
├── app.py              # Main Flask server with all detection logic
├── requirements.txt    # Python dependencies
└── README.md           # This file
```

---

## 🚀 Quick Start

### 1. Install Python

Make sure you have **Python 3.8+** installed. Check with:

```bash
python --version
```

### 2. Install Dependencies

```bash
cd scamshield-backend
pip install -r requirements.txt
```

### 3. Run the Server

```bash
python app.py
```

The server will start at **http://127.0.0.1:5000**

---

## 📡 API Endpoints

### `GET /api/health`

Health check endpoint.

```bash
curl http://127.0.0.1:5000/api/health
```

**Response:**
```json
{
  "status": "ok",
  "service": "ScamShield API",
  "version": "1.0.0",
  "timestamp": "2026-04-25T10:00:00Z"
}
```

---

### `POST /api/scan`

Scan a message or URL for scam indicators.

**Request:**
```bash
curl -X POST http://127.0.0.1:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"text": "URGENT! Your bank account is blocked. Click here to verify: http://fake-bank-login.xyz/verify"}'
```

**Response:**
```json
{
  "status": "Dangerous",
  "confidence": 95,
  "risk_score": 90,
  "reasons": [
    "Contains urgent / pressuring language to force quick action",
    "Claims your account is blocked or compromised — classic fear tactic",
    "References banking / financial information",
    "Requests identity verification — may be phishing",
    "Promises free rewards / cashback — common scam lure",
    "URL uses insecure HTTP instead of HTTPS",
    "Uses suspicious top-level domain (.xyz)",
    "URL path contains sensitive keyword: 'verify'"
  ],
  "detected_keywords": ["bank", "account blocked", "urgent", "verify now", "click here", "http", ".xyz", "verify"],
  "recommendation": "🚨 HIGH RISK — Do NOT click any links, share personal information, or respond to this message.",
  "urls_found": 1,
  "scanned_at": "2026-04-25T10:00:00Z",
  "disclaimer": "This analysis is based on heuristic pattern matching and does not guarantee 100% accuracy."
}
```

---

## 🧪 Test Examples

### Safe Message
```json
{"text": "Hey, are we still meeting for coffee tomorrow at 3pm?"}
```
→ Status: **Safe** | Risk Score: **0**

### Suspicious Message
```json
{"text": "Congratulations! You have won a FREE gift card. Click here to claim your prize now!"}
```
→ Status: **Suspicious** | Risk Score: **~50**

### Dangerous Message
```json
{"text": "URGENT: Your SBI account is suspended! Share your OTP and UPI PIN immediately to verify your account: http://sbi-verify.tk/login"}
```
→ Status: **Dangerous** | Risk Score: **90+**

### Phishing URL
```json
{"text": "http://192.168.1.100/paypal-login/secure/verify.html"}
```
→ Status: **Dangerous** | Risk Score: **70+**

---

## 🔗 Frontend Integration

Add this JavaScript to your frontend to connect with the ScamShield API:

```javascript
async function scanWithBackend(inputText) {
  try {
    const response = await fetch('http://127.0.0.1:5000/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: inputText })
    });

    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.message || 'Scan failed');
    }

    const result = await response.json();
    console.log('Scan result:', result);
    return result;
  } catch (error) {
    console.error('ScamShield API error:', error);
    return null;
  }
}
```

---

## 🔒 Privacy

- **No data is stored.** All analysis happens in-memory and is discarded after the response.
- **No logging of user input.** We do not log, save, or share the text you submit.
- **CORS enabled.** The API accepts cross-origin requests from your frontend.

---

## 📊 Risk Scoring

| Score Range | Status       | Meaning                                       |
|-------------|-------------|-----------------------------------------------|
| 0 – 39      | ✅ Safe       | No significant scam indicators detected        |
| 40 – 69     | ⚠️ Suspicious | Some red flags found — proceed with caution    |
| 70 – 100    | 🚨 Dangerous  | Strong scam indicators — do not interact       |

### What gets checked:
- 🔑 Dangerous keywords (OTP, password, bank, KYC, etc.)
- 🎁 Suspicious keywords (free, win, prize, lottery, etc.)
- 🔗 URL analysis (HTTP, shorteners, suspicious TLDs, IP addresses)
- 🏷️ Brand impersonation detection
- 📢 Text style (ALL CAPS, excessive exclamation marks)
- 📱 External contact requests (WhatsApp, Telegram, etc.)

---

## License

MIT — use freely for personal and commercial projects.
