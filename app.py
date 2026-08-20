from flask import Flask, render_template, request, jsonify

from scanner.url_scanner import scan_url
from scanner.email_scanner import scan_email

from database.database import (
    init_db,
    add_scan,
    get_history,
    get_statistics
)


app = Flask(__name__)


# ---------------------------------------------------------
# DATABASE INITIALIZATION
# ---------------------------------------------------------

init_db()


# ---------------------------------------------------------
# HOME
# ---------------------------------------------------------

@app.route("/")
def home():

    statistics = get_statistics()
    history = get_history(20)

    return render_template(
        "index.html",
        statistics=statistics,
        history=history
    )


# ---------------------------------------------------------
# URL SCANNER
# ---------------------------------------------------------

@app.route("/scan-url", methods=["POST"])
def scan_url_route():

    data = request.get_json(silent=True) or {}

    url = str(
        data.get("url", "")
    ).strip()

    # Empty URL
    if not url:

        return jsonify({
            "success": False,
            "message": "Please enter a URL."
        }), 400

    # Maximum URL length
    if len(url) > 3000:

        return jsonify({
            "success": False,
            "message": "URL is too long."
        }), 400

    try:

        print()
        print("=" * 60)
        print("PHISHGUARD URL SCAN")
        print("=" * 60)
        print("Target:", url)

        # Scan URL
        result = scan_url(url)

        print("Threat:", result.get("threat"))
        print("Risk Score:", result.get("risk_score"))
        print("Risk Level:", result.get("risk_level"))

        # -------------------------------------------------
        # Save result to database
        # -------------------------------------------------

        add_scan(
            scan_type="URL",
            target=url,
            threat=result.get("threat", "UNKNOWN"),
            risk_score=result.get("risk_score", 0),
            risk_level=result.get(
                "risk_level",
                "UNKNOWN"
            )
        )

        # -------------------------------------------------
        # Return result
        # -------------------------------------------------

        return jsonify({
            "success": True,
            "result": result
        })

    except Exception as error:

        print()
        print("❌ URL SCAN ERROR")
        print(type(error).__name__)
        print(str(error))
        print("=" * 60)

        return jsonify({
            "success": False,
            "message": "Unable to scan this URL.",
            "error": str(error)
        }), 500


# ---------------------------------------------------------
# EMAIL SCANNER
# ---------------------------------------------------------

@app.route("/scan-email", methods=["POST"])
def scan_email_route():

    data = request.get_json(silent=True) or {}

    email_text = str(
        data.get("email", "")
    ).strip()

    # Empty email
    if not email_text:

        return jsonify({
            "success": False,
            "message": "Please enter email content."
        }), 400

    # Maximum email size
    if len(email_text) > 50000:

        return jsonify({
            "success": False,
            "message": "Email content is too large."
        }), 400

    try:

        result = scan_email(email_text)

        # Save email scan
        add_scan(
            scan_type="EMAIL",
            target=email_text[:200],
            threat=result.get(
                "threat",
                "UNKNOWN"
            ),
            risk_score=result.get(
                "risk_score",
                0
            ),
            risk_level=result.get(
                "risk_level",
                "UNKNOWN"
            )
        )

        return jsonify({
            "success": True,
            "result": result
        })

    except Exception as error:

        print()
        print("❌ EMAIL SCAN ERROR")
        print(type(error).__name__)
        print(str(error))

        return jsonify({
            "success": False,
            "message": "Unable to scan this email.",
            "error": str(error)
        }), 500


# ---------------------------------------------------------
# STATISTICS API
# ---------------------------------------------------------

@app.route("/api/statistics")
def statistics():

    return jsonify(
        get_statistics()
    )


# ---------------------------------------------------------
# HISTORY API
# ---------------------------------------------------------

@app.route("/api/history")
def history():

    return jsonify(
        get_history(20)
    )


# ---------------------------------------------------------
# RUN SERVER
# ---------------------------------------------------------

if __name__ == "__main__":

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )