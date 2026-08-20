# ============================================================
# PHISHGUARD - INTELLIGENT URL SCANNER
# ============================================================

import os
import re
import time
import base64
import ipaddress

from urllib.parse import urlparse, unquote

import requests
from dotenv import load_dotenv


# ============================================================
# CONFIGURATION
# ============================================================

load_dotenv()

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

VT_BASE_URL = "https://www.virustotal.com/api/v3"

REQUEST_TIMEOUT = 8

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 "
    "(KHTML, like Gecko) "
    "Chrome/151.0.0.0 Safari/537.36"
)


# ============================================================
# URL NORMALIZATION
# ============================================================

def normalize_url(url):
    if not url:
        return None

    url = str(url).strip()

    if not url:
        return None

    url = url.strip("<>").strip()

    # Add HTTPS only for parsing convenience.
    # This does NOT mean the website is safe.
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    try:
        parsed = urlparse(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return None

        if not parsed.netloc:
            return None

        if " " in parsed.netloc:
            return None

        if not parsed.hostname:
            return None

        # Validate port
        try:
            if parsed.port is not None:
                if not 1 <= parsed.port <= 65535:
                    return None
        except ValueError:
            return None

        return url

    except Exception:
        return None


# ============================================================
# DOMAIN
# ============================================================

def get_domain(url):
    try:
        parsed = urlparse(url)

        if parsed.hostname:
            return parsed.hostname.lower().rstrip(".")

        return ""

    except Exception:
        return ""


# ============================================================
# IP ADDRESS
# ============================================================

def is_ip_address(hostname):
    if not hostname:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True

    except ValueError:
        return False


# ============================================================
# DOMAIN PARTS
# ============================================================

def get_domain_parts(domain):
    if not domain:
        return []

    return [
        part
        for part in domain.lower().split(".")
        if part
    ]


# ============================================================
# BASE / REGISTERED DOMAIN
# ============================================================

def get_base_domain(domain):
    parts = get_domain_parts(domain)

    if len(parts) < 2:
        return domain

    common_second_level = {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.in",
        "firm.in",
        "net.in",
        "org.in",
        "gen.in",
        "ind.in",
    }

    last_two = ".".join(parts[-2:])

    if last_two in common_second_level and len(parts) >= 3:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:])


# ============================================================
# SUSPICIOUS PORT
# ============================================================

def contains_suspicious_port(url):
    try:
        parsed = urlparse(url)

        if parsed.port is None:
            return False

        common_ports = {
            80,
            443,
            8080,
            8443,
        }

        return parsed.port not in common_ports

    except Exception:
        return False


# ============================================================
# LOCAL PHISHING INDICATORS
# ============================================================

def check_local_indicators(url):

    score = 0
    reasons = []
    indicators = []

    parsed = urlparse(url)

    domain = get_domain(url)

    full_url = url.lower()

    decoded_url = unquote(
        unquote(full_url)
    )

    # --------------------------------------------------------
    # 1. HTTP / HTTPS
    # --------------------------------------------------------

    if parsed.scheme.lower() == "http":

        score += 8

        indicators.append("HTTP")

        reasons.append(
            "The website uses HTTP instead of HTTPS. "
            "HTTP does not provide encrypted transport."
        )

    else:

        indicators.append("HTTPS")

        reasons.append(
            "The website uses HTTPS. "
            "HTTPS encrypts the connection, but HTTPS alone "
            "does not prove that the website is legitimate."
        )

    # --------------------------------------------------------
    # 2. IP ADDRESS
    # --------------------------------------------------------

    if is_ip_address(domain):

        score += 30

        indicators.append("IP_ADDRESS")

        reasons.append(
            "The URL uses an IP address instead of a normal "
            "domain name. This can be associated with "
            "suspicious or temporary websites."
        )

    # --------------------------------------------------------
    # 3. @ SYMBOL
    # --------------------------------------------------------

    if "@" in full_url:

        score += 30

        indicators.append("AT_SYMBOL")

        reasons.append(
            "The URL contains '@', which can be used to "
            "hide the actual destination from users."
        )

    # --------------------------------------------------------
    # 4. USER INFORMATION
    # --------------------------------------------------------

    if parsed.username or parsed.password:

        score += 25

        indicators.append("URL_USERINFO")

        reasons.append(
            "The URL contains username/password information "
            "before the destination host."
        )

    # --------------------------------------------------------
    # 5. MANY SUBDOMAINS
    # --------------------------------------------------------

    parts = get_domain_parts(domain)

    if len(parts) >= 6:

        score += 20

        indicators.append("EXCESSIVE_SUBDOMAINS")

        reasons.append(
            "The domain contains an unusually large number "
            "of subdomains."
        )

    elif len(parts) >= 5:

        score += 12

        indicators.append("MANY_SUBDOMAINS")

        reasons.append(
            "The domain contains many subdomains."
        )

    # --------------------------------------------------------
    # 6. SUSPICIOUS KEYWORDS
    # --------------------------------------------------------

    suspicious_keywords = [
        "login",
        "log-in",
        "signin",
        "sign-in",
        "verify",
        "verification",
        "secure",
        "security",
        "account",
        "accounts",
        "update",
        "password",
        "wallet",
        "bank",
        "banking",
        "payment",
        "billing",
        "confirm",
        "confirmation",
        "recover",
        "recovery",
        "unlock",
        "credential",
        "credentials",
        "webmail",
        "support",
        "authenticate",
        "authentication",
        "reset",
        "invoice",
        "document",
        "share",
        "suspend",
        "suspended",
        "activate",
        "activation",
        "claim",
        "reward",
        "gift",
        "bonus",
    ]

    found_keywords = []

    for keyword in suspicious_keywords:

        if keyword in decoded_url:
            found_keywords.append(keyword)

    if found_keywords:

        keyword_score = min(
            18,
            len(found_keywords) * 3
        )

        score += keyword_score

        indicators.append("SUSPICIOUS_KEYWORDS")

        reasons.append(
            "Potentially sensitive keywords detected: "
            + ", ".join(found_keywords[:7])
        )

    # --------------------------------------------------------
    # 7. VERY LONG URL
    # --------------------------------------------------------

    if len(url) > 350:

        score += 15

        indicators.append("VERY_LONG_URL")

        reasons.append(
            "The URL is unusually long and may contain "
            "complex or hidden parameters."
        )

    elif len(url) > 200:

        score += 8

        indicators.append("LONG_URL")

        reasons.append(
            "The URL is longer than normal."
        )

    # --------------------------------------------------------
    # 8. MANY HYPHENS
    # --------------------------------------------------------

    hyphen_count = domain.count("-")

    if hyphen_count >= 5:

        score += 15

        indicators.append("MANY_HYPHENS")

        reasons.append(
            "The domain contains a large number of hyphens."
        )

    elif hyphen_count >= 3:

        score += 8

        indicators.append("MULTIPLE_HYPHENS")

        reasons.append(
            "The domain contains multiple hyphens."
        )

    # --------------------------------------------------------
    # 9. PUNYCODE
    # --------------------------------------------------------

    if "xn--" in domain:

        score += 25

        indicators.append("PUNYCODE")

        reasons.append(
            "The domain uses Punycode. Punycode can be "
            "legitimate, but it can also be used for "
            "look-alike domains."
        )

    # --------------------------------------------------------
    # 10. SUSPICIOUS TLD
    # --------------------------------------------------------

    suspicious_tlds = {
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".gq",
        ".top",
        ".click",
        ".work",
        ".zip",
        ".mov",
    }

    matched_tld = None

    for tld in suspicious_tlds:

        if domain.endswith(tld):

            matched_tld = tld
            break

    if matched_tld:

        score += 8

        indicators.append("SUSPICIOUS_TLD")

        reasons.append(
            f"The domain uses {matched_tld}. "
            "This TLD can be used by legitimate websites, "
            "but it has also appeared in suspicious registrations."
        )

    # --------------------------------------------------------
    # 11. DOUBLE SLASH IN PATH
    # --------------------------------------------------------

    if "//" in parsed.path:

        score += 12

        indicators.append("DOUBLE_SLASH")

        reasons.append(
            "The URL path contains multiple '//' sequences."
        )

    # --------------------------------------------------------
    # 12. ENCODED CHARACTERS
    # --------------------------------------------------------

    encoded_count = full_url.count("%")

    if encoded_count >= 10:

        score += 15

        indicators.append("MANY_ENCODED_CHARACTERS")

        reasons.append(
            "The URL contains a large number of encoded "
            "characters."
        )

    elif encoded_count >= 5:

        score += 7

        indicators.append("ENCODED_CHARACTERS")

        reasons.append(
            "The URL contains several encoded characters."
        )

    # --------------------------------------------------------
    # 13. MANY DIGITS
    # --------------------------------------------------------

    digit_count = sum(
        character.isdigit()
        for character in domain
    )

    if digit_count >= 7:

        score += 12

        indicators.append("MANY_DIGITS")

        reasons.append(
            "The domain contains an unusually high number "
            "of digits."
        )

    elif digit_count >= 4:

        score += 5

        indicators.append("SEVERAL_DIGITS")

    # --------------------------------------------------------
    # 14. LONG DOMAIN
    # --------------------------------------------------------

    if len(domain) > 50:

        score += 12

        indicators.append("LONG_DOMAIN")

        reasons.append(
            "The domain name is unusually long."
        )

    elif len(domain) > 35:

        score += 5

        indicators.append("MODERATELY_LONG_DOMAIN")

    # --------------------------------------------------------
    # 15. SUSPICIOUS PORT
    # --------------------------------------------------------

    if contains_suspicious_port(url):

        score += 8

        indicators.append("UNUSUAL_PORT")

        reasons.append(
            "The URL uses an uncommon web port."
        )

    # --------------------------------------------------------
    # 16. BRAND IMPERSONATION
    # --------------------------------------------------------

    brands = {
        "google": [
            "google.com"
        ],
        "microsoft": [
            "microsoft.com",
            "live.com",
            "office.com",
            "outlook.com"
        ],
        "paypal": [
            "paypal.com"
        ],
        "amazon": [
            "amazon.com",
            "amazon.in"
        ],
        "apple": [
            "apple.com"
        ],
        "facebook": [
            "facebook.com"
        ],
        "instagram": [
            "instagram.com"
        ],
        "netflix": [
            "netflix.com"
        ],
        "linkedin": [
            "linkedin.com"
        ],
        "whatsapp": [
            "whatsapp.com"
        ],
        "telegram": [
            "telegram.org"
        ],
    }

    brand_detected = None

    base_domain = get_base_domain(domain)

    for brand, official_domains in brands.items():

        if brand not in domain:
            continue

        legitimate = False

        for official_domain in official_domains:

            if (
                domain == official_domain
                or domain.endswith("." + official_domain)
            ):
                legitimate = True
                break

        if not legitimate:

            brand_detected = brand
            break

    if brand_detected:

        score += 35

        indicators.append(
            "BRAND_IMPERSONATION"
        )

        reasons.append(
            f"The domain contains the brand name "
            f"'{brand_detected}' but does not match "
            "its known official domain."
        )

    # --------------------------------------------------------
    # 17. BRAND + SECURITY COMBINATION
    # --------------------------------------------------------

    brand_words = [
        "google",
        "microsoft",
        "paypal",
        "amazon",
        "apple",
        "facebook",
        "instagram",
        "netflix",
        "linkedin",
        "whatsapp",
        "telegram",
    ]

    security_words = [
        "login",
        "signin",
        "verify",
        "secure",
        "account",
        "password",
        "update",
        "confirm",
    ]

    found_brand = None

    for brand in brand_words:

        if brand in domain:
            found_brand = brand
            break

    found_security_word = None

    for word in security_words:

        if word in decoded_url:

            found_security_word = word
            break

    if found_brand and found_security_word:

        official_domains_for_brand = brands.get(
            found_brand,
            []
        )

        is_official = any(
            domain == official
            or domain.endswith("." + official)
            for official in official_domains_for_brand
        )

        if not is_official:

            score += 15

            indicators.append(
                "BRAND_SECURITY_PATTERN"
            )

            reasons.append(
                f"The URL combines '{found_brand}' "
                f"with '{found_security_word}', which "
                "can indicate brand impersonation."
            )

    # --------------------------------------------------------
    # 18. SUSPICIOUS PATH
    # --------------------------------------------------------

    suspicious_path_words = [
        "login",
        "signin",
        "verify",
        "password",
        "credential",
        "payment",
        "wallet",
        "bank",
        "account",
        "security",
    ]

    path_hits = []

    path = parsed.path.lower()

    for word in suspicious_path_words:

        if word in path:
            path_hits.append(word)

    if len(path_hits) >= 3:

        score += 12

        indicators.append(
            "SUSPICIOUS_PATH"
        )

        reasons.append(
            "Multiple sensitive keywords were found "
            "in the URL path."
        )

    # --------------------------------------------------------
    # 19. LOOK-ALIKE DOMAIN
    # --------------------------------------------------------

    lookalike_patterns = [
        "paypa1",
        "g00gle",
        "goog1e",
        "micr0soft",
        "amaz0n",
        "faceb00k",
        "netf1ix",
        "app1e",
        "instagrarn",
        "rnicrosoft",
    ]

    for pattern in lookalike_patterns:

        if pattern.lower() in domain.lower():

            score += 30

            indicators.append(
                "LOOKALIKE_DOMAIN"
            )

            reasons.append(
                "The domain contains a possible look-alike "
                "or character-substitution pattern."
            )

            break

    # --------------------------------------------------------
    # 20. DOMAIN LABEL WITH EXCESSIVE RANDOMNESS
    # --------------------------------------------------------

    labels = get_domain_parts(domain)

    if labels:

        longest_label = max(
            labels,
            key=len
        )

        letters = sum(
            c.isalpha()
            for c in longest_label
        )

        digits = sum(
            c.isdigit()
            for c in longest_label
        )

        if (
            len(longest_label) >= 18
            and digits >= 4
            and letters >= 5
        ):

            score += 8

            indicators.append(
                "RANDOM_DOMAIN_PATTERN"
            )

            reasons.append(
                "A domain component contains an unusual "
                "combination of letters and digits."
            )

    # --------------------------------------------------------
    # LIMIT LOCAL SCORE
    # --------------------------------------------------------

    score = min(score, 75)

    return score, reasons, indicators


# ============================================================
# VIRUSTOTAL URL ID
# ============================================================

def get_vt_url_id(url):

    encoded = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("utf-8")

    return encoded.rstrip("=")


# ============================================================
# VIRUSTOTAL HEADERS
# ============================================================

def get_vt_headers():

    return {
        "x-apikey": VIRUSTOTAL_API_KEY,
        "Accept": "application/json",
    }


# ============================================================
# EMPTY VIRUSTOTAL RESULT
# ============================================================

def empty_vt_result(url=None):

    permalink = None

    if url:
        permalink = (
            "https://www.virustotal.com/gui/url/"
            + get_vt_url_id(url)
        )

    return {
        "available": False,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "total": 0,
        "permalink": permalink,
        "analysis_status": "unknown",
        "source": "none",
        "error": None,
    }


# ============================================================
# VIRUSTOTAL EXISTING REPORT
# ============================================================

def get_existing_vt_report(url):

    result = empty_vt_result(url)

    result["source"] = "existing_report"

    if not VIRUSTOTAL_API_KEY:

        result["error"] = (
            "VirusTotal API key is missing."
        )

        return result

    try:

        url_id = get_vt_url_id(url)

        endpoint = (
            f"{VT_BASE_URL}/urls/{url_id}"
        )

        response = requests.get(
            endpoint,
            headers=get_vt_headers(),
            timeout=REQUEST_TIMEOUT,
        )

        print(
            "VirusTotal existing report:",
            response.status_code
        )

        if response.status_code != 200:
            return result

        data = response.json()

        attributes = (
            data
            .get("data", {})
            .get("attributes", {})
        )

        stats = attributes.get(
            "last_analysis_stats",
            {}
        )

        if not stats:
            return result

        malicious = int(
            stats.get("malicious", 0)
        )

        suspicious = int(
            stats.get("suspicious", 0)
        )

        harmless = int(
            stats.get("harmless", 0)
        )

        undetected = int(
            stats.get("undetected", 0)
        )

        result["available"] = True
        result["malicious"] = malicious
        result["suspicious"] = suspicious
        result["harmless"] = harmless
        result["undetected"] = undetected

        result["total"] = (
            malicious
            + suspicious
            + harmless
            + undetected
        )

        result["analysis_status"] = "completed"

        result["permalink"] = (
            "https://www.virustotal.com/gui/url/"
            + url_id
        )

        return result

    except requests.exceptions.Timeout:

        result["error"] = (
            "VirusTotal report request timed out."
        )

        return result

    except requests.exceptions.ConnectionError:

        result["error"] = (
            "Could not connect to VirusTotal."
        )

        return result

    except Exception as error:

        result["error"] = str(error)

        return result


# ============================================================
# VIRUSTOTAL SUBMIT
# ============================================================

def submit_to_virustotal(url):

    result = empty_vt_result(url)

    result["analysis_status"] = "pending"
    result["source"] = "new_analysis"

    if not VIRUSTOTAL_API_KEY:

        result["error"] = (
            "VirusTotal API key is missing."
        )

        return result

    try:

        print(
            "Submitting URL to VirusTotal..."
        )

        response = requests.post(
            f"{VT_BASE_URL}/urls",
            headers=get_vt_headers(),
            data={
                "url": url
            },
            timeout=REQUEST_TIMEOUT,
        )

        print(
            "VirusTotal submit:",
            response.status_code
        )

        if response.status_code not in (200, 201):

            result["error"] = (
                "VirusTotal submission failed: "
                f"HTTP {response.status_code}"
            )

            return result

        data = response.json()

        analysis_id = (
            data
            .get("data", {})
            .get("id")
        )

        if not analysis_id:

            result["error"] = (
                "VirusTotal did not return an analysis ID."
            )

            return result

        result["analysis_id"] = analysis_id

        return result

    except requests.exceptions.Timeout:

        result["error"] = (
            "VirusTotal submission timed out."
        )

        return result

    except requests.exceptions.ConnectionError:

        result["error"] = (
            "Could not connect to VirusTotal."
        )

        return result

    except Exception as error:

        result["error"] = str(error)

        return result


# ============================================================
# VIRUSTOTAL MAIN
# ============================================================

def scan_with_virustotal(url):

    empty_result = empty_vt_result(url)

    if not VIRUSTOTAL_API_KEY:

        empty_result["error"] = (
            "VirusTotal API key is missing."
        )

        return empty_result

    # --------------------------------------------------------
    # Existing report
    # --------------------------------------------------------

    existing = get_existing_vt_report(url)

    if existing.get("available"):

        print(
            "Using existing VirusTotal report."
        )

        return existing

    # --------------------------------------------------------
    # Submit new scan
    # --------------------------------------------------------

    submitted = submit_to_virustotal(url)

    if submitted.get("error"):
        return submitted

    analysis_id = submitted.get(
        "analysis_id"
    )

    if not analysis_id:
        return submitted

    analysis_url = (
        f"{VT_BASE_URL}/analyses/"
        f"{analysis_id}"
    )

    # --------------------------------------------------------
    # Poll analysis
    # --------------------------------------------------------

    for attempt in range(1, 4):

        try:

            time.sleep(2)

            response = requests.get(
                analysis_url,
                headers=get_vt_headers(),
                timeout=REQUEST_TIMEOUT,
            )

            print(
                f"VirusTotal analysis "
                f"{attempt}/3:",
                response.status_code
            )

            if response.status_code != 200:
                continue

            data = response.json()

            attributes = (
                data
                .get("data", {})
                .get("attributes", {})
            )

            status = attributes.get(
                "status",
                "unknown"
            )

            submitted["analysis_status"] = status

            if status != "completed":
                continue

            stats = attributes.get(
                "stats",
                {}
            )

            malicious = int(
                stats.get("malicious", 0)
            )

            suspicious = int(
                stats.get("suspicious", 0)
            )

            harmless = int(
                stats.get("harmless", 0)
            )

            undetected = int(
                stats.get("undetected", 0)
            )

            submitted["available"] = True
            submitted["malicious"] = malicious
            submitted["suspicious"] = suspicious
            submitted["harmless"] = harmless
            submitted["undetected"] = undetected

            submitted["total"] = (
                malicious
                + suspicious
                + harmless
                + undetected
            )

            submitted["analysis_status"] = (
                "completed"
            )

            submitted["permalink"] = (
                "https://www.virustotal.com/gui/url/"
                + get_vt_url_id(url)
            )

            return submitted

        except requests.exceptions.Timeout:

            submitted["error"] = (
                "VirusTotal analysis request timed out."
            )

        except requests.exceptions.ConnectionError:

            submitted["error"] = (
                "Could not connect to VirusTotal."
            )

        except Exception as error:

            submitted["error"] = str(error)

    # --------------------------------------------------------
    # Still processing
    # --------------------------------------------------------

    submitted["available"] = False

    submitted["analysis_status"] = "pending"

    submitted["error"] = (
        "VirusTotal analysis is still processing."
    )

    return submitted


# ============================================================
# WEBSITE AVAILABILITY
# ============================================================

def check_website_availability(url):

    result = {
        "checked": False,
        "reachable": None,
        "status_code": None,
        "final_url": None,
        "redirects": 0,
        "error": None,
    }

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": (
            "text/html,application/xhtml+xml,"
            "application/xml;q=0.9,*/*;q=0.8"
        ),
    }

    try:

        response = requests.get(
            url,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )

        result["checked"] = True

        result["status_code"] = (
            response.status_code
        )

        result["reachable"] = (
            response.status_code < 500
        )

        result["final_url"] = response.url

        result["redirects"] = len(
            response.history
        )

        return result

    except requests.exceptions.SSLError:

        result["checked"] = True
        result["reachable"] = False

        result["error"] = (
            "SSL/TLS certificate verification failed."
        )

        return result

    except requests.exceptions.Timeout:

        result["checked"] = True
        result["reachable"] = False

        result["error"] = (
            "Website request timed out."
        )

        return result

    except requests.exceptions.ConnectionError:

        result["checked"] = True
        result["reachable"] = False

        result["error"] = (
            "The website could not be reached."
        )

        return result

    except Exception as error:

        result["checked"] = True
        result["reachable"] = False

        result["error"] = str(error)

        return result


# ============================================================
# FINAL RISK CALCULATION
# ============================================================

def calculate_risk(
    local_score,
    vt_result,
    domain,
    website_result
):

    vt_available = bool(
        vt_result.get("available", False)
    )

    malicious = int(
        vt_result.get("malicious", 0)
    )

    suspicious = int(
        vt_result.get("suspicious", 0)
    )

    harmless = int(
        vt_result.get("harmless", 0)
    )

    undetected = int(
        vt_result.get("undetected", 0)
    )

    website_checked = bool(
        website_result.get("checked", False)
    )

    reachable = website_result.get(
        "reachable"
    )

    # ========================================================
    # 1. STRONG VIRUSTOTAL MALICIOUS CONSENSUS
    # ========================================================

    if malicious >= 5:

        return 95, "MALICIOUS"

    if malicious >= 3:

        return 90, "HIGH RISK"

    if malicious == 2:

        score = max(
            70,
            local_score + 35
        )

        return min(score, 95), "HIGH RISK"

    # ========================================================
    # 2. ONE MALICIOUS DETECTION
    # ========================================================

    if malicious == 1:

        if local_score >= 35:

            score = max(
                60,
                local_score + 20
            )

            return min(score, 85), "HIGH RISK"

        score = max(
            35,
            local_score + 10
        )

        return min(score, 65), "SUSPICIOUS"

    # ========================================================
    # 3. VIRUSTOTAL SUSPICIOUS
    # ========================================================

    if suspicious >= 5:

        score = max(
            60,
            local_score + 30
        )

        return min(score, 85), "SUSPICIOUS"

    if suspicious >= 2:

        score = max(
            45,
            local_score + 20
        )

        return min(score, 75), "MEDIUM RISK"

    if suspicious == 1:

        score = max(
            30,
            local_score + 10
        )

        return min(score, 60), "SUSPICIOUS"

    # ========================================================
    # 4. LOCAL HIGH RISK
    # ========================================================

    if local_score >= 60:

        return (
            min(local_score + 10, 85),
            "HIGH RISK"
        )

    if local_score >= 40:

        return (
            min(local_score + 5, 65),
            "SUSPICIOUS"
        )

    if local_score >= 25:

        return (
            local_score,
            "LOW RISK"
        )

    # ========================================================
    # 5. WEBSITE UNREACHABLE
    # ========================================================
    #
    # IMPORTANT:
    # Timeout is NOT phishing proof.
    # We add only a small uncertainty penalty.
    #

    if website_checked and reachable is False:

        if vt_available and harmless > 0:

            return (
                max(local_score, 5),
                "LIKELY SAFE"
            )

        return (
            max(local_score, 10),
            "UNKNOWN"
        )

    # ========================================================
    # 6. VT AVAILABLE AND CLEAN
    # ========================================================

    if vt_available:

        if (
            malicious == 0
            and suspicious == 0
            and harmless > 0
        ):

            return (
                max(local_score, 5),
                "LIKELY SAFE"
            )

        if (
            malicious == 0
            and suspicious == 0
            and harmless == 0
            and undetected > 0
        ):

            return (
                max(local_score, 10),
                "UNKNOWN"
            )

    # ========================================================
    # 7. VT UNAVAILABLE
    # ========================================================

    if not vt_available:

        if local_score < 15:

            return (
                max(local_score, 10),
                "UNKNOWN"
            )

        return (
            local_score,
            "UNKNOWN"
        )

    # ========================================================
    # DEFAULT
    # ========================================================

    return (
        max(local_score, 10),
        "UNKNOWN"
    )


# ============================================================
# MAIN URL SCANNER
# ============================================================

def scan_url(url):

    original_url = url

    # ========================================================
    # NORMALIZE
    # ========================================================

    normalized_url = normalize_url(url)

    if not normalized_url:

        return {
            "success": False,
            "url": original_url,
            "domain": "",
            "threat": "INVALID",
            "risk_score": 100,
            "risk_level": "HIGH",
            "level": "HIGH",
            "reasons": [
                "Please enter a valid URL."
            ],
            "local_analysis": {
                "score": 100,
                "indicators": [
                    "Invalid URL."
                ],
            },
            "website": {},
            "virustotal": {
                "available": False,
                "error": "Invalid URL.",
            },
        }

    url = normalized_url

    domain = get_domain(url)

    print()
    print("=" * 65)
    print("PHISHGUARD INTELLIGENT URL SCAN")
    print("=" * 65)
    print("URL:", url)
    print("Domain:", domain)

    # ========================================================
    # LOCAL ANALYSIS
    # ========================================================

    (
        local_score,
        local_reasons,
        indicators,
    ) = check_local_indicators(url)

    print(
        "Local score:",
        local_score
    )

    # ========================================================
    # WEBSITE AVAILABILITY
    # ========================================================

    website_result = (
        check_website_availability(url)
    )

    print(
        "Website reachable:",
        website_result.get("reachable")
    )

    # ========================================================
    # VIRUSTOTAL
    # ========================================================

    vt_result = scan_with_virustotal(url)

    print(
        "VirusTotal available:",
        vt_result.get("available")
    )

    # ========================================================
    # FINAL RISK
    # ========================================================

    (
        risk_score,
        threat,
    ) = calculate_risk(
        local_score,
        vt_result,
        domain,
        website_result,
    )

    # ========================================================
    # REASONS
    # ========================================================

    reasons = list(
        local_reasons
    )

    # ========================================================
    # WEBSITE STATUS
    # ========================================================

    if website_result.get("checked"):

        status_code = (
            website_result.get("status_code")
        )

        reachable = (
            website_result.get("reachable")
        )

        if reachable is True:

            if status_code:

                reasons.append(
                    f"The website responded with HTTP "
                    f"status {status_code}."
                )

        elif reachable is False:

            reasons.append(
                "The website could not be successfully "
                "reached during this scan."
            )

            if website_result.get("error"):

                reasons.append(
                    "Website check: "
                    + str(
                        website_result["error"]
                    )
                )

            # Important explanation
            reasons.append(
                "Website unavailability alone does not "
                "prove that the URL is phishing."
            )

    # ========================================================
    # REDIRECTS
    # ========================================================

    redirects = website_result.get(
        "redirects",
        0
    )

    if redirects >= 3:

        reasons.append(
            f"The website used {redirects} redirects "
            "before reaching its final destination."
        )

    # ========================================================
    # VIRUSTOTAL EXPLANATION
    # ========================================================

    if vt_result.get("available"):

        malicious = int(
            vt_result.get(
                "malicious",
                0
            )
        )

        suspicious = int(
            vt_result.get(
                "suspicious",
                0
            )
        )

        harmless = int(
            vt_result.get(
                "harmless",
                0
            )
        )

        undetected = int(
            vt_result.get(
                "undetected",
                0
            )
        )

        if malicious >= 3:

            reasons.append(
                "VirusTotal detected malicious activity "
                f"with {malicious} security engine(s)."
            )

        elif malicious == 2:

            reasons.append(
                "VirusTotal detected malicious activity "
                f"with {malicious} security engine(s)."
            )

        elif malicious == 1:

            reasons.append(
                "One VirusTotal engine flagged this URL. "
                "A single detection is not treated as "
                "conclusive proof by itself."
            )

        elif suspicious >= 2:

            reasons.append(
                "VirusTotal marked this URL suspicious "
                f"with {suspicious} security engine(s)."
            )

        else:

            reasons.append(
                "VirusTotal did not detect malicious activity "
                "in its available security engines."
            )

        reasons.append(
            "VirusTotal results: "
            f"{malicious} malicious, "
            f"{suspicious} suspicious, "
            f"{harmless} harmless, "
            f"{undetected} undetected."
        )

    else:

        reasons.append(
            "VirusTotal reputation could not be confirmed "
            "during this scan."
        )

        if vt_result.get("error"):

            reasons.append(
                "VirusTotal: "
                + str(
                    vt_result["error"]
                )
            )

    # ========================================================
    # HTTPS EXPLANATION
    # ========================================================

    parsed = urlparse(url)

    if parsed.scheme.lower() == "https":

        reasons.append(
            "HTTPS protects the connection, but it does "
            "not prove that the domain itself is legitimate."
        )

    else:

        reasons.append(
            "HTTP does not automatically mean phishing. "
            "It means the connection is not protected by HTTPS."
        )

    # ========================================================
    # NO REASONS
    # ========================================================

    if not reasons:

        reasons.append(
            "No major phishing indicators were detected."
        )

    # ========================================================
    # RISK LEVEL
    # ========================================================

    if risk_score >= 70:

        risk_level = "HIGH"

    elif risk_score >= 40:

        risk_level = "MEDIUM"

    else:

        risk_level = "LOW"

    # ========================================================
    # FINAL RESULT
    # ========================================================

    result = {

        "success": True,

        "url": url,

        "domain": domain,

        "threat": threat,

        "risk_score": int(
            max(
                0,
                min(
                    100,
                    risk_score
                )
            )
        ),

        "risk_level": risk_level,

        "level": risk_level,

        "reasons": reasons,

        "local_analysis": {

            "score": local_score,

            "indicators": local_reasons,

            "detected_patterns": indicators,
        },

        "website": website_result,

        "virustotal": vt_result,
    }

    # ========================================================
    # CONSOLE
    # ========================================================

    print()
    print("FINAL RESULT")
    print("-" * 65)

    print(
        "Threat:",
        result["threat"]
    )

    print(
        "Risk Score:",
        result["risk_score"]
    )

    print(
        "Risk Level:",
        result["risk_level"]
    )

    print("=" * 65)

    return result


# ============================================================
# BACKWARD COMPATIBILITY
# ============================================================

def scan_website(url):

    return scan_url(url)


# ============================================================
# DIRECT TEST
# ============================================================

if __name__ == "__main__":

    print()
    print("=" * 65)
    print("PHISHGUARD URL SCANNER TEST")
    print("=" * 65)

    test_url = input(
        "Enter URL: "
    ).strip()

    result = scan_url(
        test_url
    )

    print()
    print("RESULT")
    print("-" * 65)

    print(
        "URL:",
        result.get("url")
    )

    print(
        "Domain:",
        result.get("domain")
    )

    print(
        "Threat:",
        result.get("threat")
    )

    print(
        "Risk Score:",
        result.get("risk_score")
    )

    print(
        "Risk Level:",
        result.get("risk_level")
    )

    print()
    print("Reasons:")

    for reason in result.get(
        "reasons",
        []
    ):

        print(
            "-",
            reason
        )

    print()
    print("Website:")

    website = result.get(
        "website",
        {}
    )

    print(
        "Reachable:",
        website.get("reachable")
    )

    print(
        "Status:",
        website.get("status_code")
    )

    print(
        "Redirects:",
        website.get("redirects")
    )

    print()
    print("VirusTotal:")

    vt = result.get(
        "virustotal",
        {}
    )

    print(
        "Available:",
        vt.get("available")
    )

    print(
        "Status:",
        vt.get("analysis_status")
    )

    print(
        "Malicious:",
        vt.get("malicious")
    )

    print(
        "Suspicious:",
        vt.get("suspicious")
    )

    print(
        "Harmless:",
        vt.get("harmless")
    )

    print(
        "Undetected:",
        vt.get("undetected")
    )

    print(
        "Report:",
        vt.get("permalink")
    )