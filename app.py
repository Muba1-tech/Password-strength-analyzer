"""
Password Strength Analyzer
---------------------------
A single-file Flask app that scores password strength, checks for
common/breached patterns, estimates entropy, and prevents reuse of
old passwords via a local SQLite hash store.

Run:
    pip install flask
    python app.py
Then open http://127.0.0.1:5000
"""

import re
import math
import sqlite3
import hashlib
from pathlib import Path
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)
DB_PATH = Path(__file__).parent / "password_history.db"

# A small sample of extremely common passwords (extend as needed)
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "qwerty",
    "abc123", "111111", "123123", "admin", "letmein", "welcome",
    "monkey", "dragon", "iloveyou", "sunshine", "master", "football",
    "password1", "qwerty123"
}


# ---------------------------------------------------------------------
# Database (stores only salted hashes, never plaintext)
# ---------------------------------------------------------------------
def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS password_hashes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)


def hash_password(password: str, user_id: str) -> str:
    # Salt with user_id so identical passwords across users hash differently
    salted = f"{user_id}:{password}".encode("utf-8")
    return hashlib.sha256(salted).hexdigest()


def is_reused(password: str, user_id: str) -> bool:
    h = hash_password(password, user_id)
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "SELECT 1 FROM password_hashes WHERE user_id=? AND hash=?",
            (user_id, h),
        )
        return cur.fetchone() is not None


def store_password(password: str, user_id: str):
    h = hash_password(password, user_id)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO password_hashes (user_id, hash) VALUES (?, ?)",
            (user_id, h),
        )


# ---------------------------------------------------------------------
# Core analysis logic
# ---------------------------------------------------------------------
def calculate_entropy(password: str) -> float:
    """Shannon-style entropy estimate based on character pool size."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 32
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def analyze_password(password: str) -> dict:
    checks = {
        "length_ok": len(password) >= 12,
        "has_lower": bool(re.search(r"[a-z]", password)),
        "has_upper": bool(re.search(r"[A-Z]", password)),
        "has_digit": bool(re.search(r"[0-9]", password)),
        "has_symbol": bool(re.search(r"[^a-zA-Z0-9]", password)),
        "no_common": password.lower() not in COMMON_PASSWORDS,
        "no_repeats": not re.search(r"(.)\1{2,}", password),  # aaa, 111
        "no_sequential": not has_sequential_chars(password),
    }

    score = sum(checks.values())
    entropy = calculate_entropy(password)

    if score <= 3:
        rating = "Very Weak"
    elif score <= 5:
        rating = "Weak"
    elif score <= 6:
        rating = "Moderate"
    elif score <= 7:
        rating = "Strong"
    else:
        rating = "Very Strong"

    return {
        "score": score,
        "max_score": len(checks),
        "rating": rating,
        "entropy_bits": entropy,
        "checks": checks,
        "suggestions": build_suggestions(checks, password),
    }


def has_sequential_chars(password: str) -> bool:
    sequences = "abcdefghijklmnopqrstuvwxyz0123456789"
    lower = password.lower()
    for i in range(len(lower) - 2):
        chunk = lower[i:i + 3]
        if chunk in sequences or chunk[::-1] in sequences:
            return True
    return False


def build_suggestions(checks: dict, password: str) -> list:
    tips = []
    if not checks["length_ok"]:
        tips.append("Use at least 12 characters — longer passwords are exponentially harder to crack.")
    if not checks["has_upper"]:
        tips.append("Add uppercase letters.")
    if not checks["has_lower"]:
        tips.append("Add lowercase letters.")
    if not checks["has_digit"]:
        tips.append("Add numbers.")
    if not checks["has_symbol"]:
        tips.append("Add symbols like !@#$%^&*.")
    if not checks["no_common"]:
        tips.append("This is a commonly used password — choose something less predictable.")
    if not checks["no_repeats"]:
        tips.append("Avoid repeating the same character 3+ times in a row.")
    if not checks["no_sequential"]:
        tips.append("Avoid sequential patterns like 'abc' or '123'.")
    if not tips:
        tips.append("Great password! Consider using a password manager to keep it unique per site.")
    return tips


def generate_alternative(password: str) -> str:
    """Suggest a stronger variant by padding + injecting complexity."""
    import random
    import string

    symbols = "!@#$%^&*"
    base = re.sub(r"[^a-zA-Z0-9]", "", password) or "Secure"
    base = base[0].upper() + base[1:] if base else "Secure"

    extra_digits = "".join(random.choices(string.digits, k=3))
    extra_symbol = random.choice(symbols)
    filler = "".join(random.choices(string.ascii_letters, k=4))

    return f"{base}{filler}{extra_digits}{extra_symbol}"


# ---------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------
@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE)


@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json(force=True)
    password = data.get("password", "")
    user_id = data.get("user_id", "anonymous")
    check_reuse = data.get("check_reuse", False)

    if not password:
        return jsonify({"error": "Password is required"}), 400

    result = analyze_password(password)
    result["alternative"] = generate_alternative(password)

    if check_reuse:
        result["is_reused"] = is_reused(password, user_id)
        if not result["is_reused"]:
            store_password(password, user_id)

    return jsonify(result)


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Password Strength Analyzer</title>
<style>
  body { font-family: 'Segoe UI', sans-serif; background: #0f1117; color: #e6e6e6;
         display: flex; justify-content: center; padding: 60px 20px; }
  .card { background: #171a23; border: 1px solid #2a2e3a; border-radius: 12px;
          padding: 32px; width: 100%; max-width: 480px; }
  h1 { font-size: 20px; margin-bottom: 20px; }
  input[type=password], input[type=text] {
    width: 100%; padding: 12px; border-radius: 8px; border: 1px solid #2a2e3a;
    background: #0f1117; color: #fff; font-size: 14px; margin-bottom: 12px; box-sizing: border-box;
  }
  label { font-size: 13px; color: #9aa0ac; display: block; margin: 10px 0 4px; }
  button { background: #4f7cff; color: white; border: none; padding: 12px 20px;
           border-radius: 8px; cursor: pointer; font-size: 14px; width: 100%; }
  button:hover { background: #3f66db; }
  .bar-bg { background: #2a2e3a; border-radius: 6px; height: 10px; margin: 16px 0 6px; overflow: hidden; }
  .bar-fill { height: 100%; transition: width .3s ease; }
  .rating { font-weight: 600; margin-bottom: 6px; }
  ul { padding-left: 18px; font-size: 13px; color: #c7cad1; }
  .alt-box { background: #0f1117; border: 1px dashed #4f7cff; padding: 10px;
             border-radius: 8px; font-family: monospace; margin-top: 8px; word-break: break-all; }
  .checkrow { font-size: 13px; margin: 8px 0; }
  .yes { color: #4ade80; } .no { color: #f87171; }
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Password Strength Analyzer</h1>

  <label>Password</label>
  <input type="password" id="password" placeholder="Enter a password">

  <label><input type="checkbox" id="checkReuse"> Check against my previous passwords</label>
  <input type="text" id="userId" placeholder="User ID (only needed for reuse check)" style="display:none;">

  <button onclick="analyzePassword()">Analyze</button>

  <div id="result" style="margin-top:24px; display:none;">
    <div class="rating" id="ratingText"></div>
    <div class="bar-bg"><div class="bar-fill" id="barFill"></div></div>
    <div id="entropyText" style="font-size:12px; color:#9aa0ac; margin-bottom:14px;"></div>

    <div id="checksList"></div>

    <h3 style="font-size:14px; margin-top:16px;">Suggestions</h3>
    <ul id="suggestionsList"></ul>

    <h3 style="font-size:14px; margin-top:16px;">Stronger Alternative</h3>
    <div class="alt-box" id="altBox"></div>

    <div id="reuseText" style="margin-top:10px; font-size:13px;"></div>
  </div>
</div>

<script>
document.getElementById('checkReuse').addEventListener('change', (e) => {
  document.getElementById('userId').style.display = e.target.checked ? 'block' : 'none';
});

async function analyzePassword() {
  const password = document.getElementById('password').value;
  const checkReuse = document.getElementById('checkReuse').checked;
  const userId = document.getElementById('userId').value || 'anonymous';
  if (!password) return alert('Enter a password first.');

  const res = await fetch('/api/analyze', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({password, check_reuse: checkReuse, user_id: userId})
  });
  const data = await res.json();

  document.getElementById('result').style.display = 'block';
  document.getElementById('ratingText').textContent = `Rating: ${data.rating} (${data.score}/${data.max_score})`;
  document.getElementById('entropyText').textContent = `Estimated entropy: ${data.entropy_bits} bits`;

  const pct = (data.score / data.max_score) * 100;
  const colors = {'Very Weak':'#f87171','Weak':'#fb923c','Moderate':'#facc15','Strong':'#4ade80','Very Strong':'#22c55e'};
  const fill = document.getElementById('barFill');
  fill.style.width = pct + '%';
  fill.style.background = colors[data.rating] || '#4f7cff';

  const checksList = document.getElementById('checksList');
  checksList.innerHTML = '';
  const labels = {
    length_ok: 'At least 12 characters', has_lower: 'Lowercase letters', has_upper: 'Uppercase letters',
    has_digit: 'Numbers', has_symbol: 'Symbols', no_common: 'Not a common password',
    no_repeats: 'No repeated characters', no_sequential: 'No sequential patterns'
  };
  for (const [key, val] of Object.entries(data.checks)) {
    const div = document.createElement('div');
    div.className = 'checkrow';
    div.innerHTML = `<span class="${val ? 'yes' : 'no'}">${val ? '✔' : '✘'}</span> ${labels[key]}`;
    checksList.appendChild(div);
  }

  const sugList = document.getElementById('suggestionsList');
  sugList.innerHTML = '';
  data.suggestions.forEach(s => {
    const li = document.createElement('li');
    li.textContent = s;
    sugList.appendChild(li);
  });

  document.getElementById('altBox').textContent = data.alternative;

  const reuseText = document.getElementById('reuseText');
  if (checkReuse) {
    reuseText.textContent = data.is_reused
      ? '⚠️ This password matches one you have used before.'
      : '✅ This password has not been used before (now saved to history).';
  } else {
    reuseText.textContent = '';
  }
}
</script>
</body>
</html>
"""

if __name__ == "__main__":
    init_db()
    app.run(debug=True)