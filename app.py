
import socket
import ipaddress
from urllib.parse import urlparse, urljoin

import requests
from flask import Flask, jsonify, render_template, request

from backend.feature_extractor import extract_features
from backend.html_analyzer import analyze_html


app = Flask(__name__)

MAX_HTML_SIZE = 1_000_000
REQUEST_TIMEOUT = 8


def validate_url(url):
    """Validate URL and block access to private network addresses."""

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid website URL.")

    if parsed.port and parsed.port not in (80, 443):
        raise ValueError("Custom ports are not allowed.")

    hostname = parsed.hostname

    try:
        addresses = socket.getaddrinfo(
            hostname, None, type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError("Website hostname could not be resolved.")

    if not addresses:
        raise ValueError("No network address found.")

    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])

        if not ip.is_global:
            raise ValueError("Private or non-public addresses are blocked.")

    return parsed


MAX_REDIRECTS = 5


def fetch_html(url):
    """Download limited HTML, following redirects safely (each hop is validated)."""

    session = requests.Session()
    session.trust_env = False

    current_url = url

    for _ in range(MAX_REDIRECTS + 1):
        validate_url(current_url)

        with session.get(
            current_url,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": "Phish-Hunter/1.0"}
        ) as response:

            if response.is_redirect:
                location = response.headers.get("Location")

                if not location:
                    raise ValueError("Redirect without a destination.")

                current_url = urljoin(current_url, location)
                continue

            response.raise_for_status()

            content_type = response.headers.get("Content-Type", "").lower()

            if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
                raise ValueError("The URL did not return an HTML page.")

            content = bytearray()

            for chunk in response.iter_content(chunk_size=8192):
                content.extend(chunk)

                if len(content) > MAX_HTML_SIZE:
                    raise ValueError("HTML page exceeds the 1 MB limit.")

            html = content.decode(
                response.encoding or "utf-8",
                errors="replace"
            )

            return html, current_url

    raise ValueError("Too many redirects.")


def calculate_risk(url_features, html_results):
    """Calculate an explainable heuristic risk score."""

    indicators = []

    def add_indicator(title, description, points):
        indicators.append({
            "title": title,
            "description": description,
            "points": points
        })

    if url_features["suspicious_keyword_count"] > 0:
        add_indicator(
            "Suspicious URL",
            "Contains phishing-related keywords.",
            30
        )

    if url_features["has_ip"]:
        add_indicator(
            "IP Address in URL",
            "Website uses an IP address instead of a hostname.",
            20
        )

    if not url_features["https"]:
        add_indicator(
            "No HTTPS",
            "Website does not use HTTPS.",
            10
        )

    if url_features["has_punycode"]:
        add_indicator(
            "Punycode Domain",
            "Domain contains an encoded internationalized hostname.",
            15
        )

    if html_results["external_form_actions"]:
        add_indicator(
            "External Form Action",
            "Form submits data to an external domain.",
            25
        )

    if html_results["password_fields_count"]:
        add_indicator(
            "Password Field",
            "Password input field detected.",
            10
        )

    if html_results["iframes_count"]:
        add_indicator(
            "Iframe Detected",
            "Embedded iframe elements found.",
            10
        )

    if html_results["external_links_count"]:
        add_indicator(
            "External Links",
            "Links to other domains detected.",
            5
        )

    if html_results["suspicious_keywords"]:
        add_indicator(
            "Suspicious Content",
            "Phishing-related phrases found in page text.",
            7
        )

    score = min(sum(item["points"] for item in indicators), 100)

    if score >= 70:
        level = "High Risk"
        description = "Multiple suspicious indicators were detected."
    elif score >= 40:
        level = "Suspicious"
        description = "Several security indicators require attention."
    else:
        level = "Low Risk"
        description = "Few suspicious indicators were detected."

    return score, level, description, indicators


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    try:
        data = request.get_json(silent=True) or {}
        url = data.get("url", "").strip()

        if not url or len(url) > 2048:
            return jsonify({
                "success": False,
                "error": "Please provide a valid URL."
            }), 400

        validate_url(url)

        url_features = extract_features(url)
        html, final_url = fetch_html(url)
        html_results = analyze_html(html, final_url)

        score, level, description, indicators = calculate_risk(
            url_features, html_results
        )

        return jsonify({
            "success": True,
            "risk_score": score,
            "risk_level": level,
            "description": description,
            "indicators": indicators,
            "summary": {
                "url_length": url_features["url_length"],
                "subdomains": url_features["subdomain_count"],
                "forms_count": html_results["forms_count"],
                "password_fields_count": html_results["password_fields_count"],
                "hidden_fields_count": html_results["hidden_fields_count"],
                "iframes_count": html_results["iframes_count"],
                "external_links_count": html_results["external_links_count"],
                "suspicious_keywords_count": len(
                    html_results["suspicious_keywords"]
                )
            }
        })

    except ValueError as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 400

    except requests.RequestException:
        return jsonify({
            "success": False,
            "error": "Unable to retrieve the website."
        }), 502

    except Exception:
        app.logger.exception("Website scan failed")

        return jsonify({
            "success": False,
            "error": "An internal analysis error occurred."
        }), 500


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
