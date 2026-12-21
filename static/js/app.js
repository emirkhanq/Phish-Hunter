const scanForm = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const scanButton = document.getElementById("scanButton");
const clearButton = document.getElementById("clearButton");
const loading = document.getElementById("loading");
const results = document.getElementById("results");
const scanError = document.getElementById("scanError");
const scanErrorMessage = document.getElementById("scanErrorMessage");
const historyList = document.getElementById("historyList");
const historyEmpty = document.getElementById("historyEmpty");
const clearHistoryButton = document.getElementById("clearHistory");

const HISTORY_KEY = "phishHunterHistory";
const HISTORY_LIMIT = 8;

function riskClass(score) {
    if (score >= 70) return "high-risk";
    if (score >= 40) return "medium-risk";
    return "low-risk";
}

/* ---------- local history (browser only) ---------- */
function loadHistory() {
    try {
        const raw = localStorage.getItem(HISTORY_KEY);
        const list = raw ? JSON.parse(raw) : [];
        return Array.isArray(list) ? list : [];
    } catch (e) {
        return [];
    }
}

function saveHistory(list) {
    try {
        localStorage.setItem(HISTORY_KEY, JSON.stringify(list));
    } catch (e) {
        /* storage unavailable: history simply stays empty */
    }
}

function renderHistory() {
    const list = loadHistory();
    historyList.replaceChildren();
    historyEmpty.hidden = list.length > 0;
    clearHistoryButton.hidden = list.length === 0;

    list.forEach(item => {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "history-item";

        const url = document.createElement("span");
        url.className = "h-url";
        url.textContent = item.url;

        const time = document.createElement("span");
        time.className = "h-time";
        time.textContent = new Date(item.time).toLocaleString();

        const badge = document.createElement("span");
        badge.className = "h-badge " + riskClass(Number(item.score));
        badge.textContent = `${item.level} · ${item.score}`;

        row.append(url, time, badge);
        row.addEventListener("click", () => {
            urlInput.value = item.url;
            urlInput.focus();
            window.scrollTo({ top: 0, behavior: "smooth" });
        });
        historyList.appendChild(row);
    });
}

function addToHistory(url, data) {
    const list = loadHistory().filter(item => item.url !== url);
    list.unshift({
        url,
        score: Number(data.risk_score),
        level: String(data.risk_level),
        time: Date.now()
    });
    saveHistory(list.slice(0, HISTORY_LIMIT));
    renderHistory();
}

clearHistoryButton.addEventListener("click", () => {
    saveHistory([]);
    renderHistory();
});

/* ---------- URL breakdown (computed in the browser) ---------- */
function renderBreakdown(rawUrl) {
    const box = document.getElementById("urlBreakdown");
    box.replaceChildren();

    let parsed;
    try {
        parsed = new URL(rawUrl);
    } catch (e) {
        box.textContent = rawUrl;
        return;
    }

    const proto = document.createElement("span");
    proto.className = "proto" + (parsed.protocol === "http:" ? " insecure" : "");
    proto.textContent = parsed.protocol + "//";

    const host = document.createElement("span");
    host.className = "host";
    host.textContent = parsed.host;

    const rest = document.createElement("span");
    rest.className = "rest";
    rest.textContent = parsed.pathname + parsed.search + parsed.hash;

    box.append(proto, host, rest);
}

/* ---------- UI state ---------- */
clearButton.addEventListener("click", () => {
    urlInput.value = "";
    urlInput.focus();
    results.hidden = true;
    loading.hidden = true;
    scanError.hidden = true;
});

function showError(message) {
    scanErrorMessage.textContent = message;
    scanError.hidden = false;
    results.hidden = true;
    scanError.scrollIntoView({ behavior: "smooth", block: "center" });
}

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
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Website analysis failed.");
        }

        displayResults(data, url);
        addToHistory(url, data);

    } catch (error) {
        showError(error.message || "An unexpected error occurred.");

    } finally {
        scanButton.disabled = false;
        scanButton.textContent = "Scan Website";
        loading.hidden = true;
    }
});

function displayResults(data, url) {
    results.hidden = false;

    /* ---------- ML model verdict (primary) ---------- */
    const verdictCard = document.getElementById("verdictCard");
    if (data.ml_probability === null || data.ml_probability === undefined) {
        verdictCard.hidden = true;
    } else {
        verdictCard.hidden = false;
        const prob = Number(data.ml_probability);
        const isPhish = data.ml_verdict === "Phishing";
        verdictCard.classList.toggle("phishing", isPhish);
        verdictCard.classList.toggle("legit", !isPhish);
        document.getElementById("verdictBadge").textContent = data.ml_verdict;
        document.getElementById("mlProb").textContent = `${prob}%`;
        document.getElementById("probFill").style.width = `${Math.max(2, Math.min(prob, 100))}%`;
        document.getElementById("verdictNote").textContent = isPhish
            ? "The model sees structural signs typical of a phishing page."
            : "The model finds this page consistent with a legitimate site.";
    }

    const score = Number(data.risk_score);

    document.getElementById("riskScore").textContent = `${score} / 100`;
    document.getElementById("riskLevel").textContent = data.risk_level;
    document.getElementById("riskDescription").textContent = data.description;

    const banner = document.getElementById("riskBanner");
    banner.classList.remove("low-risk", "medium-risk", "high-risk");
    banner.classList.add(riskClass(score));
    document.getElementById("riskRing").style.setProperty("--score", Math.max(0, Math.min(score, 100)));

    renderBreakdown(url);

    const summary = data.summary;
    document.getElementById("urlLength").textContent = summary.url_length;
    document.getElementById("subdomains").textContent = summary.subdomains;
    document.getElementById("formsCount").textContent = summary.forms_count;
    document.getElementById("passwordCount").textContent = summary.password_fields_count;
    document.getElementById("hiddenCount").textContent = summary.hidden_fields_count;
    document.getElementById("iframesCount").textContent = summary.iframes_count;
    document.getElementById("externalLinks").textContent = summary.external_links_count;
    document.getElementById("keywordsCount").textContent = summary.suspicious_keywords_count;

    const indicatorList = document.getElementById("indicatorList");
    indicatorList.replaceChildren();

    if (!data.indicators.length) {
        const message = document.createElement("p");
        message.textContent = "No suspicious indicators detected.";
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

    results.scrollIntoView({ behavior: "smooth", block: "start" });
}

renderHistory();
