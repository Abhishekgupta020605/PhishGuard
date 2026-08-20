const urlInput = document.getElementById("urlInput");
const scanUrlBtn = document.getElementById("scanUrlBtn");
const urlResult = document.getElementById("urlResult");
const urlLoading = document.getElementById("urlLoading");

const emailInput = document.getElementById("emailInput");
const scanEmailBtn = document.getElementById("scanEmailBtn");
const emailResult = document.getElementById("emailResult");
const emailLoading = document.getElementById("emailLoading");


function getLevelClass(level) {
    if (level === "HIGH") return "high";
    if (level === "MEDIUM") return "medium";
    return "low";
}


function displayResult(result, container) {

    const levelClass = getLevelClass(result.level);

    const reasons = result.reasons
        .map(reason => `<li>${escapeHtml(reason)}</li>`)
        .join("");

    container.innerHTML = `
        <div class="result">
            <h3>Security Analysis</h3>

            <p>
                <strong>Threat:</strong>
                ${escapeHtml(result.threat)}
            </p>

            <div class="score ${levelClass}">
                ${result.risk_score}/100
            </div>

            <p>
                <strong>Risk Level:</strong>
                ${escapeHtml(result.level)}
            </p>

            <h4 style="margin-top:20px;">Why?</h4>

            <ul class="reasons">
                ${reasons}
            </ul>
        </div>
    `;
}


function escapeHtml(value) {
    return String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}


scanUrlBtn.addEventListener("click", async () => {

    const url = urlInput.value.trim();

    if (!url) {
        alert("Please enter a URL.");
        return;
    }

    urlLoading.classList.remove("hidden");
    urlResult.innerHTML = "";

    try {

        const response = await fetch("/scan-url", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!data.success) {
            throw new Error(data.message || "Scan failed.");
        }

        displayResult(data.result, urlResult);

    } catch (error) {

        urlResult.innerHTML = `
            <div class="result">
                <h3>⚠️ Error</h3>
                <p>${escapeHtml(error.message)}</p>
            </div>
        `;

    } finally {
        urlLoading.classList.add("hidden");
    }
});


scanEmailBtn.addEventListener("click", async () => {

    const email = emailInput.value.trim();

    if (!email) {
        alert("Please paste an email or message.");
        return;
    }

    emailLoading.classList.remove("hidden");
    emailResult.innerHTML = "";

    try {

        const response = await fetch("/scan-email", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ email })
        });

        const data = await response.json();

        if (!data.success) {
            throw new Error(data.message || "Scan failed.");
        }

        displayResult(data.result, emailResult);

    } catch (error) {

        emailResult.innerHTML = `
            <div class="result">
                <h3>⚠️ Error</h3>
                <p>${escapeHtml(error.message)}</p>
            </div>
        `;

    } finally {
        emailLoading.classList.add("hidden");
    }
});
