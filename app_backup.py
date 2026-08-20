from flask import Flask, render_template, request, jsonify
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
