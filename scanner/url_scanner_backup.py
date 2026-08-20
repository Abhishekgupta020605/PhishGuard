import os
import re
import time
import base64
import requests

from urllib.parse import urlparse
from dotenv import load_dotenv


# Load .env file
load_dotenv()

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls"


SUSPICIOUS_WORDS = [
    "login",
    "signin",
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
    "refund",
    "bonus",
    "free",
    "claim",
    "urgent",
    "support",
]


def basic_url_analysis(url):
    """
    Performs local/rule-based phishing analysis.
    """

    score = 0
    reasons = []

    original_url = url.strip()

    # Add scheme if missing
    if not re.match(r"^https?://", original_url, re.IGNORECASE):
        normalized_url = "https://" + original_url
    else:
        normalized_url = original_url

    parsed = urlparse(normalized_url)

    domain = parsed.netloc.lower()

    # Remove port
    clean_domain = domain.split(":")[0]

    path = parsed.path.lower()

    # -------------------------------------------------
    # HTTPS CHECK
    # -------------------------------------------------

    if parsed.scheme != "https":
        score += 15
        reasons.append("Website is not using HTTPS.")

    # -------------------------------------------------
    # IP ADDRESS CHECK
    # -------------------------------------------------

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", clean_domain):
        score += 30
        reasons.append(
            "The URL uses an IP address instead of a normal domain."
        )

    # -------------------------------------------------
    # @ SYMBOL CHECK
    # -------------------------------------------------

    if "@" in normalized_url:
        score += 25
        reasons.append(
            "The URL contains an @ symbol, which can hide the real destination."
        )

    # -------------------------------------------------
    # LONG URL CHECK
    # -------------------------------------------------

    if len(normalized_url) > 100:
        score += 10
        reasons.append("The URL is unusually long.")

    # -------------------------------------------------
    # TOO MANY SUBDOMAINS
    # -------------------------------------------------

    subdomain_count = max(0, len(clean_domain.split(".")) - 2)

    if subdomain_count >= 3:
        score += 15
        reasons.append(
            "The domain contains an unusually large number of subdomains."
        )

    # -------------------------------------------------
    # MANY HYPHENS
    # -------------------------------------------------

    if clean_domain.count("-") >= 3:
        score += 15
        reasons.append(
            "The domain contains multiple hyphens."
        )

    # -------------------------------------------------
    # PUNYCODE
    # -------------------------------------------------

    if "xn--" in clean_domain:
        score += 25
        reasons.append(
            "The domain uses punycode, which can be used for look-alike domains."
        )

    # -------------------------------------------------
    # SUSPICIOUS KEYWORDS
    # -------------------------------------------------

    found_words = []

    combined_text = clean_domain + " " + path

    for word in SUSPICIOUS_WORDS:
        if word in combined_text:
            found_words.append(word)

    if found_words:

        keyword_score = min(25, len(found_words) * 5)

        score += keyword_score

        reasons.append(
            "Suspicious keywords detected: "
            + ", ".join(found_words)
        )

    # -------------------------------------------------
    # QUERY STRING
    # -------------------------------------------------

    if parsed.query and len(parsed.query) > 80:
        score += 10
        reasons.append(
            "The URL contains an unusually large query string."
        )

    # Limit score
    score = min(score, 100)

    return {
        "original_url": original_url,
        "normalized_url": normalized_url,
        "domain": clean_domain,
        "score": score,
        "reasons": reasons,
    }


def get_virustotal_url_id(url):
    """
    VirusTotal uses a URL-safe Base64 identifier.
    Padding '=' characters are removed.
    """

    encoded = base64.urlsafe_b64encode(
        url.encode()
    ).decode().strip("=")

    return encoded


def check_virustotal(url):
    """
    Check URL against VirusTotal.

    Returns:
        detection information
    """

    if not VIRUSTOTAL_API_KEY:

        return {
            "available": False,
            "error": "VirusTotal API key is not configured."
        }

    headers = {
        "x-apikey": VIRUSTOTAL_API_KEY
    }

    try:

        # ---------------------------------------------
        # Step 1: Submit URL to VirusTotal
        # ---------------------------------------------

        response = requests.post(
            VIRUSTOTAL_URL,
            headers=headers,
            data={
                "url": url
            },
            timeout=20
        )

        # API error
        if response.status_code not in (200, 201):

            return {
                "available": False,
                "error": (
                    f"VirusTotal API returned HTTP "
                    f"{response.status_code}"
                )
            }

        submission = response.json()

        analysis_id = (
            submission
            .get("data", {})
            .get("id")
        )

        if not analysis_id:

            return {
                "available": False,
                "error": "VirusTotal did not return an analysis ID."
            }

        # ---------------------------------------------
        # Step 2: Wait for analysis
        # ---------------------------------------------

        analysis_url = (
            f"https://www.virustotal.com/api/v3/analyses/"
            f"{analysis_id}"
        )

        analysis_data = None

        for _ in range(8):

            analysis_response = requests.get(
                analysis_url,
                headers=headers,
                timeout=20
            )

            if analysis_response.status_code != 200:

                return {
                    "available": False,
                    "error": (
                        "Unable to retrieve VirusTotal analysis."
                    )
                }

            analysis_data = analysis_response.json()

            status = (
                analysis_data
                .get("data", {})
                .get("attributes", {})
                .get("status")
            )

            if status == "completed":
                break

            time.sleep(2)

        # ---------------------------------------------
        # Step 3: Read statistics
        # ---------------------------------------------

        attributes = (
            analysis_data
            .get("data", {})
            .get("attributes", {})
        )

        stats = attributes.get("stats", {})

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))

        total = (
            malicious
            + suspicious
            + harmless
            + undetected
        )

        return {
            "available": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total": total,
        }

    except requests.exceptions.Timeout:

        return {
            "available": False,
            "error": "VirusTotal request timed out."
        }

    except requests.exceptions.RequestException as error:

        return {
            "available": False,
            "error": f"VirusTotal network error: {error}"
        }

    except Exception as error:

        return {
            "available": False,
            "error": f"Unexpected VirusTotal error: {error}"
        }


def calculate_final_result(basic_result, vt_result):
    """
    Combines local analysis and VirusTotal detection.
    """

    final_score = basic_result["score"]

    reasons = list(basic_result["reasons"])

    if vt_result.get("available"):

        malicious = vt_result["malicious"]
        suspicious = vt_result["suspicious"]

        # Strong VirusTotal detections
        if malicious > 0:

            final_score += min(
                60,
                malicious * 8
            )

            reasons.append(
                f"VirusTotal detected this URL as malicious "
                f"by {malicious} security engine(s)."
            )

        if suspicious > 0:

            final_score += min(
                30,
                suspicious * 5
            )

            reasons.append(
                f"VirusTotal marked this URL suspicious "
                f"by {suspicious} security engine(s)."
            )

    else:

        reasons.append(
            "VirusTotal analysis was unavailable, so the result "
            "is based only on local phishing indicators."
        )

    final_score = min(final_score, 100)

    # ---------------------------------------------
    # Final threat level
    # ---------------------------------------------

    if final_score >= 70:

        threat = "PHISHING"
        level = "HIGH"

    elif final_score >= 40:

        threat = "SUSPICIOUS"
        level = "MEDIUM"

    else:

        threat = "LIKELY SAFE"
        level = "LOW"

    return {
        "risk_score": final_score,
        "threat": threat,
        "level": level,
        "reasons": reasons,
    }


def scan_url(url):

    # ---------------------------------------------
    # Basic analysis
    # ---------------------------------------------

    basic_result = basic_url_analysis(url)

    normalized_url = basic_result["normalized_url"]

    # ---------------------------------------------
    # VirusTotal
    # ---------------------------------------------

    vt_result = check_virustotal(
        normalized_url
    )

    # ---------------------------------------------
    # Final combined result
    # ---------------------------------------------

    final_result = calculate_final_result(
        basic_result,
        vt_result
    )

    return {
        "url": basic_result["original_url"],
        "normalized_url": normalized_url,
        "domain": basic_result["domain"],

        "risk_score": final_result["risk_score"],

        "threat": final_result["threat"],

        "level": final_result["level"],

        "reasons": final_result["reasons"],

        "virustotal": vt_result,
    }