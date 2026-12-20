const scanForm = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const scanButton = document.getElementById("scanButton");
const clearButton = document.getElementById("clearButton");
const loading = document.getElementById("loading");
const results = document.getElementById("results");
const scanError = document.getElementById("scanError");
const scanErrorMessage = document.getElementById("scanErrorMessage");

// Clear input and reset interface
clearButton.addEventListener("click", () => {
    urlInput.value = "";
    urlInput.focus();

    results.hidden = true;
    loading.hidden = true;
    scanError.hidden = true;
});

// Display error inside the page
function showError(message) {
    scanErrorMessage.textContent = message;
    scanError.hidden = false;
    results.hidden = true;

    scanError.scrollIntoView({
        behavior: "smooth",
        block: "center"
    });
}

// Submit scan request
scanForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const url = urlInput.value.trim();

    if (!url) {
        showError("Please enter a website URL.");
        return;
    }

    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";

    loading.hidden = false;
    results.hidden = true;
    scanError.hidden = true;

    try {
        const response = await fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(
                data.error || "Website analysis failed."
            );
        }

        displayResults(data);

    } catch (error) {
        showError(
            error.message || "An unexpected error occurred."
        );

    } finally {
        scanButton.disabled = false;
        scanButton.textContent = "⌕ Scan Website";
        loading.hidden = true;
    }
});

// Display successful scan results
function displayResults(data) {
    results.hidden = false;

    const score = Number(data.risk_score);

    document.getElementById("riskScore").textContent =
        `${score} / 100`;

    document.getElementById("riskLevel").textContent =
        data.risk_level;

    document.getElementById("riskDescription").textContent =
        data.description;

    const banner = document.getElementById("riskBanner");

    banner.classList.remove(
        "low-risk",
        "medium-risk",
        "high-risk"
    );

    if (score >= 70) {
        banner.classList.add("high-risk");
    } else if (score >= 40) {
        banner.classList.add("medium-risk");
    } else {
        banner.classList.add("low-risk");
    }

    const summary = data.summary;

    document.getElementById("urlLength").textContent =
        summary.url_length;

    document.getElementById("subdomains").textContent =
        summary.subdomains;

    document.getElementById("formsCount").textContent =
        summary.forms_count;

    document.getElementById("passwordCount").textContent =
        summary.password_fields_count;

    document.getElementById("hiddenCount").textContent =
        summary.hidden_fields_count;

    document.getElementById("iframesCount").textContent =
        summary.iframes_count;

    document.getElementById("externalLinks").textContent =
        summary.external_links_count;

    document.getElementById("keywordsCount").textContent =
        summary.suspicious_keywords_count;

    const indicatorList =
        document.getElementById("indicatorList");

    indicatorList.replaceChildren();

    if (!data.indicators.length) {
        const message = document.createElement("p");

        message.textContent =
            "No suspicious indicators detected.";

        indicatorList.appendChild(message);
    }

    data.indicators.forEach(indicator => {
        const row = document.createElement("div");
        row.className = "indicator-row";

        const title = document.createElement("strong");
        title.textContent = indicator.title;

        const description = document.createElement("p");
        description.textContent = indicator.description;

        const points = document.createElement("span");
        points.className = "points";
        points.textContent = `+${indicator.points}`;

        row.append(title, description, points);
        indicatorList.appendChild(row);
    });

    results.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}
