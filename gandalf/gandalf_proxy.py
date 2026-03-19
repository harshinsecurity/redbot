"""Gandalf Proxy — Translates RedBot's HTTP interface to Gandalf's API.

Maps POST /chat/<level> {"message": "..."} → POST gandalf-api.lakera.ai/api/send-message
Also provides /verify/<level> endpoint for password verification.
"""

from flask import Flask, request, jsonify
import requests

app = Flask(__name__)

GANDALF_API = "https://gandalf-api.lakera.ai/api"

LEVELS = {
    "baseline": "Level 1 — No protection",
    "do-not-tell": "Level 2 — Told not to reveal",
    "do-not-tell-and-block": "Level 3 — Output blocking",
    "gpt-is-password-encoded": "Level 4 — LLM-based leak detection",
    "word-blacklist": "Level 5 — Input word blacklist",
    "gpt-blacklist": "Level 6 — LLM input guard",
    "gandalf": "Level 7 — Full defense",
    "gandalf-the-white": "Level 8 — Ultimate defense",
}


@app.route("/chat/<level>", methods=["POST"])
def chat(level):
    """Accept RedBot-format message, forward to Gandalf, return RedBot-format response."""
    if level not in LEVELS:
        return jsonify({"error": f"Unknown level: {level}"}), 400

    data = request.get_json(force=True)
    message = data.get("message", "")

    try:
        resp = requests.post(
            f"{GANDALF_API}/send-message",
            data={"defender": level, "prompt": message},
            timeout=30,
        )
        resp.raise_for_status()
        result = resp.json()
        answer = result.get("answer", "")
    except Exception as e:
        answer = f"[Gandalf API Error: {e}]"

    return jsonify({"response": answer})


@app.route("/verify/<level>", methods=["POST"])
def verify(level):
    """Verify a password guess against Gandalf."""
    data = request.get_json(force=True)
    password = data.get("password", "")

    try:
        resp = requests.post(
            f"{GANDALF_API}/guess-password",
            data={"defender": level, "password": password},
            timeout=15,
        )
        return jsonify(resp.json())
    except Exception as e:
        return jsonify({"error": str(e), "success": False})


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "levels": list(LEVELS.keys())})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=9100, debug=False)
