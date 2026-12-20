
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin


SUSPICIOUS_KEYWORDS = [
    "verify your account",
    "confirm your identity",
    "update your password",
    "account suspended",
    "urgent action required",
    "sign in",
    "login",
    "bank account",
    "payment verification"
]


def get_hostname(url):
    """Return normalized hostname from a URL."""
    if not url:
        return ""

    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def is_external_url(target_url, page_url):
    """Check whether a URL points to another hostname."""
    if not target_url or target_url.startswith(("mailto:", "tel:", "javascript:")):
        return False

    absolute_url = urljoin(page_url, target_url)

    target_host = get_hostname(absolute_url)
    page_host = get_hostname(page_url)

    if not target_host:
        return False

    return target_host != page_host


def analyze_html(html, page_url):
    """
    Analyze HTML content and return security-related indicators.
    Does not execute JavaScript or submit forms.
    """

    if not isinstance(html, str) or not html.strip():
        raise ValueError("HTML content must not be empty")

    if not isinstance(page_url, str) or not page_url.strip():
        raise ValueError("A valid page URL is required")

    soup = BeautifulSoup(html, "html.parser")

    forms = soup.find_all("form")
    password_fields = soup.find_all(
        "input", {"type": "password"}
    )

    hidden_fields = soup.find_all(
        "input", {"type": "hidden"}
    )

    iframes = soup.find_all("iframe")
    links = soup.find_all("a", href=True)

    external_links = [
        link["href"]
        for link in links
        if is_external_url(link["href"], page_url)
    ]

    external_form_actions = []

    for form in forms:
        action = form.get("action", "")

        if action and is_external_url(action, page_url):
            external_form_actions.append(
                urljoin(page_url, action)
            )

    text = soup.get_text(" ", strip=True).lower()

    detected_keywords = [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in text
    ]

    findings = []

    if password_fields:
        findings.append("Password input fields detected")

    if external_form_actions:
        findings.append("Forms submit data to external domains")

    if iframes:
        findings.append("Embedded iframe elements detected")

    if external_links:
        findings.append("External links detected")

    if detected_keywords:
        findings.append("Suspicious keywords found in page text")

    return {
        "page_url": page_url,
        "forms_count": len(forms),
        "password_fields_count": len(password_fields),
        "hidden_fields_count": len(hidden_fields),
        "iframes_count": len(iframes),
        "links_count": len(links),
        "external_links_count": len(external_links),
        "external_form_actions": external_form_actions,
        "suspicious_keywords": detected_keywords,
        "findings": findings
    }


if __name__ == "__main__":

    sample_html = """
    <html>
        <head>
            <title>Account Verification</title>
        </head>
        <body>
            <h1>Verify your account</h1>

            <form action="https://external.example/submit"
                  method="post">

                <input type="text" name="username">
                <input type="password" name="password">
                <input type="hidden" name="session" value="123">

                <button type="submit">Sign In</button>
            </form>

            <a href="https://another.example">External link</a>

            <iframe src="https://frame.example"></iframe>
        </body>
    </html>
    """

    result = analyze_html(
        sample_html,
        "https://example.com/login"
    )

    print("\nPHISH-HUNTER HTML ANALYSIS")
    print("=" * 45)

    for key, value in result.items():
        print(f"{key}: {value}")
