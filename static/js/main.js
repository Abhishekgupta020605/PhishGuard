// =========================================================
// PHISHGUARD FRONTEND
// =========================================================

document.addEventListener("DOMContentLoaded", () => {

    // =====================================================
    // ELEMENTS
    // =====================================================

    const urlInput = document.getElementById("urlInput");
    const scanUrlBtn = document.getElementById("scanUrlBtn");
    const urlResult = document.getElementById("urlResult");
    const urlLoading = document.getElementById("urlLoading");

    const emailInput = document.getElementById("emailInput");
    const scanEmailBtn = document.getElementById("scanEmailBtn");
    const emailResult = document.getElementById("emailResult");
    const emailLoading = document.getElementById("emailLoading");


    // =====================================================
    // HTML ESCAPE
    // =====================================================

    function escapeHtml(value) {
        return String(value ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }


    // =====================================================
    // RISK CLASS
    // =====================================================

    function getLevelClass(level) {

        level = String(level || "LOW").toUpperCase();

        if (level === "HIGH") {
            return "high";
        }

        if (level === "MEDIUM") {
            return "medium";
        }

        return "low";
    }


    // =====================================================
    // THREAT CLASS
    // =====================================================

    function getThreatClass(threat) {

        threat = String(threat || "UNKNOWN").toUpperCase();

        if (
            threat.includes("MALICIOUS") ||
            threat.includes("DANGEROUS") ||
            threat.includes("HIGH")
        ) {
            return "high";
        }

        if (
            threat.includes("SUSPICIOUS") ||
            threat.includes("MEDIUM") ||
            threat.includes("RISK")
        ) {
            return "medium";
        }

        if (
            threat.includes("SAFE") ||
            threat.includes("LOW")
        ) {
            return "low";
        }

        return "medium";
    }


    // =====================================================
    // NORMALIZE SCORE
    // =====================================================

    function normalizeScore(score) {

        let value = Number(score);

        if (!Number.isFinite(value)) {
            value = 0;
        }

        value = Math.round(value);

        return Math.max(0, Math.min(100, value));
    }


    // =====================================================
    // VIRUSTOTAL DISPLAY
    // =====================================================

    function createVirusTotalHtml(vt) {

        if (!vt || typeof vt !== "object") {
            return "";
        }

        const malicious = Number(vt.malicious || 0);
        const suspicious = Number(vt.suspicious || 0);
        const harmless = Number(vt.harmless || 0);
        const undetected = Number(vt.undetected || 0);

        const available = vt.available === true;

        const permalink = vt.permalink || "";

        if (available) {

            return `
                <div class="vt-box">

                    <h4>🛡️ VirusTotal Analysis</h4>

                    <div class="vt-stats">

                        <span>
                            🔴 Malicious:
                            <strong>${malicious}</strong>
                        </span>

                        <span>
                            🟠 Suspicious:
                            <strong>${suspicious}</strong>
                        </span>

                        <span>
                            🟢 Harmless:
                            <strong>${harmless}</strong>
                        </span>

                        <span>
                            ⚪ Undetected:
                            <strong>${undetected}</strong>
                        </span>

                    </div>

                    ${
                        permalink
                            ? `
                                <a
                                    href="${escapeHtml(permalink)}"
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    class="vt-link"
                                >
                                    View VirusTotal Report ↗
                                </a>
                              `
                            : ""
                    }

                </div>
            `;
        }


        // VirusTotal unavailable / pending

        return `
            <div class="vt-box">

                <h4>🛡️ VirusTotal Analysis</h4>

                <p>
                    VirusTotal reputation could not be confirmed
                    during this scan.
                </p>

                ${
                    vt.analysis_status
                        ? `
                            <p>
                                <strong>Status:</strong>
                                ${escapeHtml(vt.analysis_status)}
                            </p>
                          `
                        : ""
                }

                ${
                    vt.error
                        ? `
                            <p>
                                ${escapeHtml(vt.error)}
                            </p>
                          `
                        : ""
                }

                ${
                    permalink
                        ? `
                            <a
                                href="${escapeHtml(permalink)}"
                                target="_blank"
                                rel="noopener noreferrer"
                                class="vt-link"
                            >
                                View VirusTotal Report ↗
                            </a>
                          `
                        : ""
                }

            </div>
        `;
    }


    // =====================================================
    // WEBSITE INFORMATION
    // =====================================================

    function createWebsiteInfo(result) {

        const domain = result.domain || "";

        if (!domain) {
            return "";
        }

        return `
            <div class="website-info">

                <p>
                    <strong>Domain:</strong>
                    ${escapeHtml(domain)}
                </p>

                ${
                    result.url
                        ? `
                            <p>
                                <strong>Scanned URL:</strong>
                                ${escapeHtml(result.url)}
                            </p>
                          `
                        : ""
                }

            </div>
        `;
    }


    // =====================================================
    // DISPLAY RESULT
    // =====================================================

    function displayResult(result, container) {

        if (!container) {
            return;
        }

        if (!result || typeof result !== "object") {

            container.innerHTML = `
                <div class="result">
                    <h3>⚠️ Invalid Scanner Response</h3>
                    <p>
                        The server returned an invalid result.
                    </p>
                </div>
            `;

            return;
        }


        // -------------------------------------------------
        // Values
        // -------------------------------------------------

        const threat =
            result.threat || "UNKNOWN";

        const level =
            result.risk_level ||
            result.level ||
            "LOW";

        const score =
            normalizeScore(result.risk_score);


        const levelClass =
            getLevelClass(level);

        const threatClass =
            getThreatClass(threat);


        // -------------------------------------------------
        // Reasons
        // -------------------------------------------------

        let reasons = Array.isArray(result.reasons)
            ? result.reasons
            : [];

        if (reasons.length === 0) {

            reasons = [
                "No detailed explanation was returned."
            ];
        }


        const reasonHtml = reasons
            .map(reason => {

                return `
                    <li>
                        ${escapeHtml(reason)}
                    </li>
                `;

            })
            .join("");


        // -------------------------------------------------
        // VirusTotal
        // -------------------------------------------------

        const vtHtml =
            createVirusTotalHtml(
                result.virustotal || {}
            );


        // -------------------------------------------------
        // Website info
        // -------------------------------------------------

        const websiteInfo =
            createWebsiteInfo(result);


        // -------------------------------------------------
        // Final result
        // -------------------------------------------------

        container.innerHTML = `

            <div class="result">

                <h3>Security Analysis</h3>


                <p>
                    <strong>Threat:</strong>

                    <span class="${threatClass}">
                        ${escapeHtml(threat)}
                    </span>
                </p>


                <div class="score ${levelClass}">
                    ${score}/100
                </div>


                <p>
                    <strong>Risk Level:</strong>
                    ${escapeHtml(level)}
                </p>


                ${websiteInfo}


                <h4 style="margin-top:20px;">
                    Why?
                </h4>


                <ul class="reasons">
                    ${reasonHtml}
                </ul>


                ${vtHtml}

            </div>

        `;
    }


    // =====================================================
    // ERROR DISPLAY
    // =====================================================

    function showError(container, message) {

        if (!container) {
            return;
        }

        container.innerHTML = `

            <div class="result">

                <h3>⚠️ Scan Error</h3>

                <p>
                    ${escapeHtml(
                        message ||
                        "Unable to scan this request."
                    )}
                </p>

            </div>

        `;
    }


    // =====================================================
    // URL SCAN
    // =====================================================

    async function scanUrl() {

        if (!urlInput || !urlResult) {
            return;
        }

        const url =
            urlInput.value.trim();


        // -------------------------------------------------
        // Empty URL
        // -------------------------------------------------

        if (!url) {

            showError(
                urlResult,
                "Please enter a website URL."
            );

            return;
        }


        // -------------------------------------------------
        // Loading
        // -------------------------------------------------

        if (scanUrlBtn) {
            scanUrlBtn.disabled = true;
        }

        if (urlLoading) {
            urlLoading.classList.remove("hidden");
        }


        urlResult.innerHTML = `

            <div class="result">

                <h3>🔍 Analysing URL...</h3>

                <p>
                    Checking URL structure,
                    phishing indicators,
                    domain information and
                    threat intelligence.
                </p>

                <p>
                    Please wait...
                </p>

            </div>

        `;


        try {

            const response =
                await fetch("/scan-url", {

                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/json",

                        "Accept":
                            "application/json"
                    },

                    body: JSON.stringify({
                        url: url
                    })
                });


            // -------------------------------------------------
            // Response parsing
            // -------------------------------------------------

            let data;

            try {

                data =
                    await response.json();

            } catch {

                throw new Error(
                    `Server returned HTTP ${response.status}`
                );
            }


            // -------------------------------------------------
            // Backend error
            // -------------------------------------------------

            if (!response.ok) {

                throw new Error(
                    data.message ||
                    data.error ||
                    `Server error (${response.status})`
                );
            }


            if (!data.success) {

                throw new Error(
                    data.message ||
                    data.error ||
                    "Unable to scan this URL."
                );
            }


            // -------------------------------------------------
            // Result
            // -------------------------------------------------

            const result =
                data.result || data;


            displayResult(
                result,
                urlResult
            );


        } catch (error) {

            console.error(
                "URL scan error:",
                error
            );


            showError(
                urlResult,
                error.message ||
                "Unable to scan this URL."
            );

        } finally {

            if (scanUrlBtn) {
                scanUrlBtn.disabled = false;
            }

            if (urlLoading) {
                urlLoading.classList.add("hidden");
            }
        }
    }


    // =====================================================
    // EMAIL SCAN
    // =====================================================

    async function scanEmail() {

        if (!emailInput || !emailResult) {
            return;
        }


        const email =
            emailInput.value.trim();


        if (!email) {

            showError(
                emailResult,
                "Please paste an email or message."
            );

            return;
        }


        // -------------------------------------------------
        // Loading
        // -------------------------------------------------

        if (scanEmailBtn) {
            scanEmailBtn.disabled = true;
        }

        if (emailLoading) {
            emailLoading.classList.remove("hidden");
        }


        emailResult.innerHTML = `

            <div class="result">

                <h3>🔍 Analysing Email...</h3>

                <p>
                    Checking phishing indicators,
                    suspicious links and message patterns.
                </p>

            </div>

        `;


        try {

            const response =
                await fetch("/scan-email", {

                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/json",

                        "Accept":
                            "application/json"
                    },

                    body: JSON.stringify({
                        email: email
                    })
                });


            let data;

            try {

                data =
                    await response.json();

            } catch {

                throw new Error(
                    `Server returned HTTP ${response.status}`
                );
            }


            if (!response.ok) {

                throw new Error(
                    data.message ||
                    data.error ||
                    `Server error (${response.status})`
                );
            }


            if (!data.success) {

                throw new Error(
                    data.message ||
                    data.error ||
                    "Unable to scan this email."
                );
            }


            const result =
                data.result || data;


            displayResult(
                result,
                emailResult
            );


        } catch (error) {

            console.error(
                "Email scan error:",
                error
            );


            showError(
                emailResult,
                error.message ||
                "Unable to scan this email."
            );


        } finally {

            if (scanEmailBtn) {
                scanEmailBtn.disabled = false;
            }

            if (emailLoading) {
                emailLoading.classList.add("hidden");
            }
        }
    }


    // =====================================================
    // BUTTON EVENTS
    // =====================================================

    if (scanUrlBtn) {

        scanUrlBtn.addEventListener(
            "click",
            scanUrl
        );
    }


    if (scanEmailBtn) {

        scanEmailBtn.addEventListener(
            "click",
            scanEmail
        );
    }


    // =====================================================
    // ENTER KEY - URL
    // =====================================================

    if (urlInput) {

        urlInput.addEventListener(
            "keydown",
            event => {

                if (event.key === "Enter") {

                    event.preventDefault();

                    if (
                        scanUrlBtn &&
                        !scanUrlBtn.disabled
                    ) {
                        scanUrl();
                    }
                }

            }
        );
    }


    // =====================================================
    // ENTER KEY - EMAIL
    // =====================================================

    if (emailInput) {

        emailInput.addEventListener(
            "keydown",
            event => {

                if (
                    event.key === "Enter" &&
                    !event.shiftKey
                ) {

                    event.preventDefault();

                    if (
                        scanEmailBtn &&
                        !scanEmailBtn.disabled
                    ) {
                        scanEmail();
                    }
                }

            }
        );
    }


    // =====================================================
    // GLOBAL ACCESS
    // =====================================================

    window.scanUrl = scanUrl;
    window.scanEmail = scanEmail;


    console.log(
        "PhishGuard frontend loaded successfully."
    );

});