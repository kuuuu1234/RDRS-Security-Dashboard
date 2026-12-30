document.addEventListener("DOMContentLoaded", () => {
    const $ = id => document.getElementById(id);

    const keys = {
        events: "rdrs_events_v1",
        secured: "rdrs_secured_v1",
        settings: "rdrs_settings_v1"
    };

    const defaults = {
        email_alerts: false,
        weekly_report: true,
        real_time_protection: true,
        auto_quarantine: true,
        excluded: "",
        language: "en",
        theme: "dark",
        frequency: "daily"
    };

    const get = (key, fallback) => {
        try {
            return JSON.parse(localStorage.getItem(key)) ?? fallback;
        } catch {
            return fallback;
        }
    };

    let events = get(keys.events, [
        {
            id: "RDRS001",
            detail: "Example: unusual file activity",
            severity: "High",
            status: "Demo only",
            time: new Date().toLocaleString(),
            type: "Demo event"
        },
        {
            id: "RDRS002",
            detail: "Example: suspicious file extension",
            severity: "Medium",
            status: "Demo only",
            time: new Date().toLocaleString(),
            type: "Demo event"
        },
        {
            id: "RDRS003",
            detail: "Browser dashboard initialized",
            severity: "Low",
            status: "Completed",
            time: new Date().toLocaleString(),
            type: "System"
        }
    ]);

    let secured = get(keys.secured, []);
    let settings = { ...defaults, ...get(keys.settings, {}) };

    const save = () => {
        localStorage.setItem(keys.events, JSON.stringify(events));
        localStorage.setItem(keys.secured, JSON.stringify(secured));
        localStorage.setItem(keys.settings, JSON.stringify(settings));
    };

    const safe = value =>
        String(value ?? "").replace(/[&<>"']/g, char => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        }[char]));

    $("current-date").textContent = new Date().toLocaleDateString("en-IN", {
        day: "numeric",
        month: "long",
        year: "numeric"
    });

    // Threat activity chart
    if (window.Chart && $("threatChart")) {
        new Chart($("threatChart"), {
            type: "line",
            data: {
                labels: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
                datasets: [{
                    label: "Security Events (demo)",
                    data: [4, 7, 5, 11, 8, 13, 9],
                    borderColor: "#3987ff",
                    backgroundColor: "rgba(57,135,255,.12)",
                    fill: true,
                    tension: 0.4,
                    borderWidth: 2,
                    pointRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: { color: "#aab8cc" }
                    }
                },
                scales: {
                    x: {
                        ticks: { color: "#8998ae" },
                        grid: { color: "#26344d" }
                    },
                    y: {
                        beginAtZero: true,
                        ticks: { color: "#8998ae" },
                        grid: { color: "#26344d" }
                    }
                }
            }
        });
    }

    // Dashboard statistics
    function stats() {
        const threats = events.filter(
            event => event.severity === "High" || event.severity === "Medium"
        ).length;

        $("files-scanned").textContent = events.filter(
            event => event.type === "Browser file check"
        ).reduce((total, event) => total + (event.fileCount || 0), 0);

        $("threat-count").textContent = String(threats).padStart(2, "0");

        $("incident-count").textContent = String(
            events.filter(event =>
                !["Resolved", "Completed"].includes(event.status)
            ).length
        ).padStart(2, "0");

        $("health-value").textContent = threats ? "85%" : "98%";

        const risk = Math.min(100, threats * 18);

        $("risk-score").textContent = risk;
        $("risk-circle").classList.remove("medium", "high");
        $("risk-label").classList.remove("risk-medium", "risk-high");

        if (risk >= 65) {
            $("risk-circle").classList.add("high");
            $("risk-label").textContent = "HIGH RISK";
            $("risk-label").classList.add("risk-high");
        } else if (risk >= 35) {
            $("risk-circle").classList.add("medium");
            $("risk-label").textContent = "MEDIUM RISK";
            $("risk-label").classList.add("risk-medium");
        } else {
            $("risk-label").textContent = "LOW RISK";
        }
    }

    function eventRow(event) {
        return `
            <tr>
                <td>${safe(event.id)}</td>
                <td>${safe(event.detail)}</td>
                <td>
                    <span class="severity ${safe(event.severity).toLowerCase()}">
                        ${safe(event.severity)}
                    </span>
                </td>
                <td>
                    <span class="event-status">${safe(event.status)}</span>
                </td>
                <td>${safe(event.time)}</td>
            </tr>
        `;
    }

    function renderEvents() {
        $("events-table").innerHTML =
            events.slice(0, 10).map(eventRow).join("") ||
            "<tr><td colspan='5'>No events.</td></tr>";

        $("full-incidents-table").innerHTML = events.map(event => `
            <tr>
                <td>${safe(event.id)}</td>
                <td>${safe(event.type)}</td>
                <td>${safe(event.detail)}</td>
                <td>${safe(event.severity)}</td>
                <td>${safe(event.time)}</td>
                <td>${safe(event.status)}</td>
            </tr>
        `).join("");
    }

    function addEvent(detail, severity, fileCount = 0) {
        events.unshift({
            id: "RDRS" + String(Date.now()).slice(-6),
            detail,
            severity,
            status: "Demo only",
            type: "Browser file check",
            fileCount,
            time: new Date().toLocaleString()
        });

        events = events.slice(0, 100);
        save();
        renderEvents();
        stats();
    }

    function renderSecured() {
        $("secured-table").innerHTML = secured.length
            ? secured.map((file, index) => `
                <tr>
                    <td>${safe(file.name)}</td>
                    <td>${safe(file.size)}</td>
                    <td>
                        <button class="secondary-btn remove-secured" data-index="${index}">
                            Remove record
                        </button>
                    </td>
                </tr>
            `).join("")
            : "<tr><td colspan='3' style='text-align:center'>No demo records.</td></tr>";
    }

    // Sidebar navigation
    const links = document.querySelectorAll(".nav-link");

    links.forEach(link => {
        link.addEventListener("click", event => {
            event.preventDefault();

            links.forEach(item => item.classList.remove("active"));
            link.classList.add("active");

            const page = link.dataset.page;
            const title = link.dataset.title || page;

            $("page-title").textContent = title;

            $("dashboard-page").classList.remove("active-page");
            $("other-page").classList.remove("active-page");

            [
                "generic-placeholder",
                "detection-page",
                "incidents-page",
                "response-page",
                "reports-page",
                "settings-page"
            ].forEach(id => {
                $(id).style.display = "none";
            });

            if (page === "dashboard") {
                $("dashboard-page").classList.add("active-page");
                return;
            }

            $("other-page").classList.add("active-page");

            if (page === "detection") {
                $("detection-page").style.display = "block";
            } else if (page === "incidents") {
                $("incidents-page").style.display = "block";
            } else if (page === "response") {
                $("response-page").style.display = "block";
                renderSecured();
            } else if (page === "reports") {
                $("reports-page").style.display = "block";
            } else if (page === "settings") {
                $("settings-page").style.display = "block";
                showSettingsMenu();
            } else {
                $("generic-placeholder").style.display = "block";

                $("generic-placeholder").innerHTML =
                    page === "monitoring"
                        ? "<div class='placeholder-icon'>◉</div><h2>Browser Demo Monitoring</h2><p>GitHub Pages cannot watch your Downloads folder. Select files manually in Detection.</p>"
                        : `<div class='placeholder-icon'>🛡</div><h2>${safe(title)}</h2><p>Demo module.</p>`;
            }
        });
    });

    // Manual browser file review
    let picker = $("rdrs-file-input");

    if (!picker) {
        picker = document.createElement("input");
        picker.id = "rdrs-file-input";
        picker.type = "file";
        picker.multiple = true;
        picker.hidden = true;
        $("detection-page").appendChild(picker);
    }

    $("start-scan-btn").addEventListener("click", () => picker.click());

    picker.addEventListener("change", async () => {
        const files = Array.from(picker.files || []);

        if (!files.length) return;

        const bar = $("scan-progress-bar");
        const status = $("scan-status");
        const result = $("scan-result");

        $("scan-progress-container").style.display = "block";
        $("start-scan-btn").textContent = "Choose Files Again";

        const matches = [];

        for (let i = 0; i < files.length; i++) {
            const file = files[i];

            status.textContent =
                `Reviewing ${file.name} (${i + 1}/${files.length})`;

            await new Promise(resolve => setTimeout(resolve, 120));

            bar.style.width =
                `${Math.round((i + 1) / files.length * 100)}%`;

            if (/\.(exe|bat|cmd|js|vbs|scr|ps1|dmg|app)$/i.test(file.name)) {
                matches.push(file.name);
            }
        }

        status.textContent = "Browser-side review complete.";

        result.innerHTML = matches.length
            ? `⚠️ ${matches.length} filename(s) matched demo rules: ${matches.map(safe).join(", ")}. This is not a malware verdict.`
            : "✓ No selected filenames matched demo rules. This does not prove files are safe.";

        addEvent(
            `Reviewed ${files.length} selected file(s); ${matches.length} matched demo filename rules.`,
            matches.length ? "Medium" : "Low",
            files.length
        );

        picker.value = "";
    });

    // Remove demo record (does not delete or move an actual file)
    $("secured-table").addEventListener("click", event => {
        const button = event.target.closest(".remove-secured");

        if (!button) return;

        secured.splice(Number(button.dataset.index), 1);
        save();
        renderSecured();
        stats();
    });

    $("refresh-btn").addEventListener("click", () => {
        renderEvents();
        stats();
    });

    // Generate report
    $("generate-report-btn").addEventListener("click", () => {
        $("report-date").textContent = new Date().toLocaleString();
        $("report-total").textContent = events.length;

        $("report-threats").textContent =
            events.filter(event => event.severity === "High").length;

        $("report-secured").textContent = secured.length;

        $("report-table-body").innerHTML = events.map(event => `
            <tr>
                <td>${safe(event.time)}</td>
                <td>${safe(event.detail)}</td>
                <td>${safe(event.severity)}</td>
                <td>${safe(event.status)}</td>
            </tr>
        `).join("");

        $("report-container").style.display = "block";
    });

    // Download CSV report
    $("download-report-btn").addEventListener("click", () => {
        const rows = [
            ["Time", "Event Details", "Severity", "Status"],
            ...events.map(event => [
                event.time,
                event.detail,
                event.severity,
                event.status
            ])
        ];

        const csv = rows.map(row =>
            row.map(value =>
                `"${String(value ?? "").replace(/"/g, '""')}"`
            ).join(",")
        ).join("\n");

        const blob = new Blob([csv], { type: "text/csv" });
        const url = URL.createObjectURL(blob);

        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = "RDRS_Audit_Report.csv";
        anchor.click();

        URL.revokeObjectURL(url);
    });

    // Language settings
    const translations = {
        en: {
            dashboard: "Dashboard",
            monitoring: "Monitoring",
            detection: "Detection",
            incidents: "Incidents",
            response: "Response",
            reports: "Reports",
            settings: "Settings"
        },
        hi: {
            dashboard: "डैशबोर्ड",
            monitoring: "निगरानी",
            detection: "पहचान",
            incidents: "घटनाएं",
            response: "प्रतिक्रिया",
            reports: "रिपोर्ट",
            settings: "सेटिंग्स"
        }
    };

    function applyLanguage(language) {
        const translation = translations[language] || translations.en;

        links.forEach(link => {
            if (translation[link.dataset.page]) {
                link.textContent =
                    `${link.dataset.icon || ""} ${translation[link.dataset.page]}`;
            }
        });
    }

    function applyTheme(theme) {
        document.body.classList.toggle("light-mode", theme === "light");
    }

    function showSettingsMenu() {
        $("settings-menu-view").style.display = "flex";
        $("settings-detail-view").style.display = "none";
    }

    document.querySelectorAll(".settings-list-item").forEach(item => {
        item.addEventListener("click", () => {
            const name = item.dataset.settingsView;

            document.querySelectorAll(".settings-view").forEach(view => {
                view.style.display = "none";
            });

            if ($("view-" + name)) {
                $("view-" + name).style.display = "block";
            }

            $("settings-view-title").textContent =
                (item.textContent.trim() || name) + " Settings";

            $("settings-menu-view").style.display = "none";
            $("settings-detail-view").style.display = "flex";
        });
    });

    $("settings-back-btn").addEventListener("click", showSettingsMenu);

    function loadSettings() {
        applyLanguage(settings.language);
        applyTheme(settings.theme);

        $("toggle-email").checked = !!settings.email_alerts;
        $("toggle-weekly").checked = settings.weekly_report !== false;
        $("toggle-rtp").checked = settings.real_time_protection !== false;
        $("toggle-autoq").checked = settings.auto_quarantine !== false;

        $("setting-excluded").value = settings.excluded || "";
        $("setting-language").value = settings.language || "en";
        $("setting-theme").value = settings.theme || "dark";
        $("setting-frequency").value = settings.frequency || "daily";
    }

    $("save-settings-btn").addEventListener("click", () => {
        settings = {
            email_alerts: $("toggle-email").checked,
            weekly_report: $("toggle-weekly").checked,
            real_time_protection: $("toggle-rtp").checked,
            auto_quarantine: $("toggle-autoq").checked,
            excluded: $("setting-excluded").value,
            language: $("setting-language").value,
            theme: $("setting-theme").value,
            frequency: $("setting-frequency").value
        };

        save();
        applyLanguage(settings.language);
        applyTheme(settings.theme);

        const button = $("save-settings-btn");
        button.textContent = "✓ Saved locally";

        setTimeout(() => {
            button.textContent = "Save";
        }, 1600);
    });

    loadSettings();
    renderEvents();
    renderSecured();
    stats();
});