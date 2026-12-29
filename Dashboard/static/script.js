document.addEventListener("DOMContentLoaded", function () {

    const dateElement = document.getElementById("current-date");
    if (dateElement) {
        dateElement.textContent = new Date().toLocaleDateString("en-IN", {
            day: "numeric", month: "long", year: "numeric"
        });
    }

    const chartCanvas = document.getElementById("threatChart");
    if (chartCanvas && typeof Chart !== "undefined") {
        new Chart(chartCanvas, {
            type: "line",
            data: {
                labels: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
                datasets: [{
                    label: "Security Events",
                    data: [4, 7, 5, 11, 8, 13, 9],
                    borderColor: "#3987ff",
                    backgroundColor: "rgba(57, 135, 255, 0.12)",
                    fill: true, tension: 0.4, borderWidth: 2,
                    pointRadius: 4, pointBackgroundColor: "#3987ff"
                }]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { labels: { color: "#aab8cc" } } },
                scales: {
                    x: { ticks: { color: "#8998ae" }, grid: { color: "#26344d" } },
                    y: { beginAtZero: true, ticks: { color: "#8998ae" }, grid: { color: "#26344d" } }
                }
            }
        });
    }

    const navLinks = document.querySelectorAll(".nav-link");
    const dashboardPage = document.getElementById("dashboard-page");
    const otherPage = document.getElementById("other-page");
    const pageTitle = document.getElementById("page-title");
    const otherTitle = document.getElementById("other-title");
    
    const genericPlaceholder = document.getElementById("generic-placeholder");
    const detectionPage = document.getElementById("detection-page");
    const incidentsPage = document.getElementById("incidents-page");
    const responsePage = document.getElementById("response-page");
    const reportsPage = document.getElementById("reports-page");
    const settingsPage = document.getElementById("settings-page");

    navLinks.forEach(function (link) {
        link.addEventListener("click", function (event) {
            event.preventDefault();
            navLinks.forEach(item => item.classList.remove("active"));
            link.classList.add("active");
            
            const page = link.dataset.page;
            const title = link.dataset.title || page;
            pageTitle.textContent = title;

            dashboardPage.classList.remove("active-page");
            otherPage.classList.remove("active-page");
            genericPlaceholder.style.display = "none";
            detectionPage.style.display = "none";
            incidentsPage.style.display = "none";
            responsePage.style.display = "none";
            reportsPage.style.display = "none";
            settingsPage.style.display = "none";

            if (page === "dashboard") {
                dashboardPage.classList.add("active-page");
                loadStats(); 
            } else {
                otherPage.classList.add("active-page");
                otherTitle.textContent = title;
                
                if (page === "detection") {
                    detectionPage.style.display = "block";
                } else if (page === "incidents") {
                    incidentsPage.style.display = "block";
                    loadFullIncidents(); 
                } else if (page === "response") {
                    responsePage.style.display = "block";
                    loadSecuredFiles();
                } else if (page === "reports") {
                    reportsPage.style.display = "block";
                } else if (page === "settings") {
                    settingsPage.style.display = "flex"; 
                    loadSettings();
                    // Ensure we start at the menu when clicking Settings
                    document.getElementById("settings-menu-view").style.display = "flex";
                    document.getElementById("settings-detail-view").style.display = "none";
                } else if (page === "monitoring") {
                    genericPlaceholder.style.display = "block";
                    genericPlaceholder.innerHTML = `
                        <div class="placeholder-icon" style="color:#25c58a">◉</div>
                        <h2>Real-Time Monitoring Active</h2>
                        <p>The system is automatically watching your system's <b>Downloads</b> folder for new files.</p>
                        <p style="margin-top:20px; color:#3987ff;">Download a file right now, and it will appear on the Dashboard instantly.</p>`;
                } else {
                    genericPlaceholder.style.display = "block";
                    genericPlaceholder.innerHTML = `
                        <div class="placeholder-icon">🛡</div>
                        <h2>${title}</h2>
                        <p>This module is available in the demo.</p>`;
                }
            }
        });
    });

    // SCANNER
    const startScanBtn = document.getElementById("start-scan-btn");
    if (startScanBtn) {
        startScanBtn.addEventListener("click", async function() {
            const btn = this;
            const progContainer = document.getElementById("scan-progress-container");
            const progBar = document.getElementById("scan-progress-bar");
            const statusTxt = document.getElementById("scan-status");
            const resultTxt = document.getElementById("scan-result");

            btn.style.display = "none";
            progContainer.style.display = "block";
            resultTxt.innerHTML = "";
            progBar.style.width = "0%";
            progBar.classList.add("scan-running");

            let progress = 0;
            const interval = setInterval(() => {
                progress += Math.random() * 15;
                if (progress > 100) progress = 100;
                progBar.style.width = progress + "%";
                
                if (progress < 30) statusTxt.textContent = "Scanning target folder...";
                else if (progress < 60) statusTxt.textContent = "Checking running processes...";
                else if (progress < 90) statusTxt.textContent = "Analyzing signatures...";
                else statusTxt.textContent = "Finalizing...";

                if (progress === 100) {
                    clearInterval(interval);
                    progBar.classList.remove("scan-running");
                    
                    fetch("/api/detect", { method: "POST" })
                        .then(res => res.json())
                        .then(data => {
                            statusTxt.textContent = "Scan Complete.";
                            resultTxt.innerHTML = `⚠️ <b>Threat Detected:</b> ${data.incident.detail} <br><span style="font-size:12px; color:#8998ae">Found ${data.total_items} files in target.</span>`;
                            btn.style.display = "inline-block";
                            btn.textContent = "Scan Again";
                            loadStats(); 
                        });
                }
            }, 200);
        });
    }

    // SECURED FILES
    async function loadSecuredFiles() {
        const res = await fetch("/api/secured_files");
        const files = await res.json();
        const tbody = document.getElementById("secured-table");
        
        if (files.length === 0) {
            tbody.innerHTML = "<tr><td colspan='3' style='text-align:center'>No files in secure isolation.</td></tr>";
            return;
        }
        tbody.innerHTML = files.map(f => `
            <tr>
                <td>${f.name}</td>
                <td>${f.size}</td>
                <td><button class="secondary-btn" onclick="deleteFile('${f.name}')" style="background:#482431; border-color:#ff647c;">Delete Permanently</button></td>
            </tr>
        `).join("");
    }

    window.deleteFile = async function(filename) {
        if(!confirm("Permanently delete this file?")) return;
        await fetch("/api/delete_secure", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ filename: filename })
        });
        loadSecuredFiles(); 
    };

    async function loadFullIncidents() {
        const res = await fetch("/api/events");
        const events = await res.json();
        const tbody = document.getElementById("full-incidents-table");
        
        if (events.length === 0) {
            tbody.innerHTML = "<tr><td colspan='6' style='text-align:center'>No incidents logged.</td></tr>";
            return;
        }
        tbody.innerHTML = events.map(e => `
            <tr>
                <td>#${e.id}</td><td>${e.type || 'Event'}</td><td>${e.detail}</td>
                <td><span class="severity ${e.severity.toLowerCase()}">${e.severity}</span></td>
                <td>${e.time}</td>
                <td><span class="event-status ${e.status === 'Resolved' ? 'safe' : ''}">${e.status}</span></td>
            </tr>
        `).join("");
    }

    function renderEventRow(e) {
        const sevClass = e.severity.toLowerCase();
        const actionBtn = (e.file_path && e.status !== "Resolved" && !e.detail.includes("Folder")) 
            ? `<button class="secondary-btn" style="padding:4px 8px; font-size:10px; margin-left:10px;" onclick="secureFile('${e.file_path.replace(/\\/g, '\\\\')}')">Secure File</button>` 
            : "";
            
        return `<tr>
            <td>#${e.id}</td><td>${e.detail} ${actionBtn}</td>
            <td><span class="severity ${sevClass}">${e.severity}</span></td>
            <td><span class="event-status ${e.status === 'Resolved' ? 'safe' : ''}">${e.status}</span></td>
            <td>${e.time}</td>
        </tr>`;
    }

    async function loadEvents() {
        const res = await fetch("/api/events");
        const events = await res.json();
        document.getElementById("events-table").innerHTML = events.map(renderEventRow).join("");
    }

    async function loadStats() {
        const res = await fetch("/api/stats");
        const s = await res.json();
        
        document.getElementById("files-scanned").textContent = s.files_scanned;
        document.getElementById("threat-count").textContent = String(s.threats).padStart(2, "0");
        document.getElementById("incident-count").textContent = String(s.incidents).padStart(2, "0");
        document.getElementById("health-value").textContent = s.health + "%";
        document.getElementById("risk-score").textContent = s.risk_score;
        
        const circle = document.getElementById("risk-circle");
        const label = document.getElementById("risk-label");
        circle.classList.remove("medium", "high");
        label.classList.remove("risk-medium", "risk-high");
        
        if (s.risk_score >= 65) { circle.classList.add("high"); label.textContent = "HIGH RISK"; label.classList.add("risk-high"); }
        else if (s.risk_score >= 35) { circle.classList.add("medium"); label.textContent = "MEDIUM RISK"; label.classList.add("risk-medium"); }
        else { label.textContent = "LOW RISK"; }
    }

    const eventSource = new EventSource("/api/stream");
    eventSource.onmessage = function(event) {
        const newEvent = JSON.parse(event.data);
        const eventsTable = document.getElementById("events-table");
        
        if (eventsTable) {
            const newRow = document.createElement("tr");
            newRow.innerHTML = renderEventRow(newEvent);
            newRow.style.backgroundColor = "rgba(57, 135, 255, 0.2)";
            setTimeout(() => newRow.style.backgroundColor = "transparent", 2000);
            eventsTable.prepend(newRow);
            if (eventsTable.children.length > 10) eventsTable.removeChild(eventsTable.lastElementChild);
        }
        loadStats(); 
    };

    window.secureFile = async function(filePath) {
        if(!confirm("Move this file to the safe folder?")) return;
        const res = await fetch("/api/secure", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ file_path: filePath })
        });
        const data = await res.json();
        if(data.success) {
            alert(data.success);
            loadEvents(); 
            loadStats();
        } else { alert("Error: " + data.error); }
    };

    // REPORTS
    const generateReportBtn = document.getElementById("generate-report-btn");
    if (generateReportBtn) {
        generateReportBtn.addEventListener("click", async function() {
            const btn = this;
            btn.textContent = "Generating...";
            
            const res = await fetch("/api/report");
            const data = await res.json();
            
            document.getElementById("report-date").textContent = data.generated_at;
            document.getElementById("report-total").textContent = data.stats.total_logs;
            document.getElementById("report-threats").textContent = data.stats.threats;
            document.getElementById("report-secured").textContent = data.stats.secured;
            
            const tbody = document.getElementById("report-table-body");
            tbody.innerHTML = data.incidents.map(inc => {
                const sevClass = inc.severity.toLowerCase();
                const statusClass = inc.status === 'Resolved' ? 'safe' : '';
                return `
                    <tr style="border-bottom: 1px solid #253147;">
                        <td style="padding: 12px 10px; font-size: 12px; color: #8998ae;">${inc.time}</td>
                        <td style="padding: 12px 10px; font-size: 12px; color: white;">${inc.detail}</td>
                        <td style="padding: 12px 10px;"><span class="severity ${sevClass}">${inc.severity}</span></td>
                        <td style="padding: 12px 10px;"><span class="event-status ${statusClass}">${inc.status}</span></td>
                    </tr>
                `;
            }).join("");
            
            document.getElementById("report-container").style.display = "block";
            btn.textContent = "Refresh Report";
            
            document.getElementById("download-report-btn").onclick = function() {
                let csvContent = "data:text/csv;charset=utf-8,";
                csvContent += "RDRS Security Audit Report\n";
                csvContent += `Generated At,${data.generated_at}\n\n`;
                csvContent += "Time,Event Details,Severity,Status\n";
                
                data.incidents.forEach(inc => {
                    const cleanDetail = inc.detail.replace(/,/g, " ");
                    csvContent += `${inc.time},${cleanDetail},${inc.severity},${inc.status}\n`;
                });
                
                const encodedUri = encodeURI(csvContent);
                const link = document.createElement("a");
                link.setAttribute("href", encodedUri);
                link.setAttribute("download", "RDRS_Audit_Report.csv");
                document.body.appendChild(link);
                link.click();
                document.body.removeChild(link);
            };
        });
    }

    // --- SETTINGS LOGIC (FULLY FUNCTIONAL) ---
    const translations = {
        "en": { dashboard: "Dashboard", monitoring: "Monitoring", detection: "Detection", incidents: "Incidents", response: "Response", reports: "Reports", settings: "Settings" },
        "es": { dashboard: "Panel", monitoring: "Monitoreo", detection: "Detección", incidents: "Incidentes", response: "Respuesta", reports: "Informes", settings: "Ajustes" },
        "fr": { dashboard: "Tableau", monitoring: "Surveillance", detection: "Détection", incidents: "Incidents", response: "Réponse", reports: "Rapports", settings: "Paramètres" },
        "de": { dashboard: "Übersicht", monitoring: "Überwachung", detection: "Erkennung", incidents: "Vorfälle", response: "Reaktion", reports: "Berichte", settings: "Einstellungen" },
        "hi": { dashboard: "डैशबोर्ड", monitoring: "निगरानी", detection: "पहचान", incidents: "घटनाएं", response: "प्रतिक्रिया", reports: "रिपोर्ट", settings: "सेटिंग्स" }
    };

    function applyLanguage(lang) {
        const t = translations[lang] || translations["en"];
        document.querySelectorAll(".nav-link").forEach(link => {
            const page = link.dataset.page;
            if (t[page]) {
                const icon = link.dataset.icon || "▦";
                link.innerHTML = `${icon} ${t[page]}`;
            }
        });
    }

    function applyTheme(theme) {
        if (theme === "light") {
            document.body.classList.add("light-mode");
        } else {
            document.body.classList.remove("light-mode");
        }
    }

    const settingsMenuView = document.getElementById("settings-menu-view");
    const settingsDetailView = document.getElementById("settings-detail-view");
    const settingsMenuItems = document.querySelectorAll(".settings-list-item");
    const settingsViews = document.querySelectorAll(".settings-view");
    const settingsViewTitle = document.getElementById("settings-view-title");
    const settingsBackBtn = document.getElementById("settings-back-btn");

    // Menu Item Click
    settingsMenuItems.forEach(item => {
        item.addEventListener("click", () => {
            settingsViews.forEach(v => v.style.display = "none");
            const viewName = item.dataset.settingsView;
            document.getElementById(`view-${viewName}`).style.display = "block";
            const titleText = item.querySelector(".icon-box span").textContent;
            settingsViewTitle.textContent = titleText + " Settings";
            settingsMenuView.style.display = "none";
            settingsDetailView.style.display = "flex";
        });
    });

    // Back Button
    settingsBackBtn.addEventListener("click", () => {
        settingsDetailView.style.display = "none";
        settingsMenuView.style.display = "flex";
    });

    async function loadSettings() {
        const res = await fetch("/api/settings");
        const s = await res.json();
        
        // Apply visual settings on load
        applyLanguage(s.language || "en");
        applyTheme(s.theme || "dark");

        // Populate form fields
        document.getElementById("toggle-email").checked = s.email_alerts || false;
        document.getElementById("toggle-weekly").checked = s.weekly_report !== false; 
        document.getElementById("toggle-rtp").checked = s.real_time_protection !== false; 
        document.getElementById("toggle-autoq").checked = s.auto_quarantine !== false; 
        document.getElementById("setting-excluded").value = s.excluded || "";
        document.getElementById("setting-language").value = s.language || "en";
        document.getElementById("setting-theme").value = s.theme || "dark";
        document.getElementById("setting-frequency").value = s.frequency || "daily";
    }

    const saveSettingsBtn = document.getElementById("save-settings-btn");
    if (saveSettingsBtn) {
        saveSettingsBtn.addEventListener("click", async function() {
            const newSettings = {
                email_alerts: document.getElementById("toggle-email").checked,
                weekly_report: document.getElementById("toggle-weekly").checked,
                real_time_protection: document.getElementById("toggle-rtp").checked,
                auto_quarantine: document.getElementById("toggle-autoq").checked,
                excluded: document.getElementById("setting-excluded").value,
                language: document.getElementById("setting-language").value,
                theme: document.getElementById("setting-theme").value,
                frequency: document.getElementById("setting-frequency").value
            };
            
            // Save to backend
            await fetch("/api/settings", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(newSettings)
            });

            // Apply immediately
            applyLanguage(newSettings.language);
            applyTheme(newSettings.theme);
            
            // Visual feedback
            const originalText = saveSettingsBtn.textContent;
            saveSettingsBtn.textContent = "✓ Saved!";
            saveSettingsBtn.style.background = "#25c58a";
            setTimeout(() => {
                saveSettingsBtn.textContent = originalText;
                saveSettingsBtn.style.background = "#3987ff";
            }, 2000);
        });
    }

    // --- INITIAL LOAD ---
    loadEvents();
    loadStats();
    setInterval(loadStats, 1000);
    
    // Load settings immediately so the theme/language is applied on startup
    loadSettings();

    const refreshBtn = document.getElementById("refresh-btn");
    if (refreshBtn) {
        refreshBtn.addEventListener("click", async function () {
            this.textContent = "Refreshing...";
            await Promise.all([loadEvents(), loadStats()]);
            this.textContent = "✓ Updated";
            setTimeout(() => this.textContent = "↻ Refresh", 1200);
        });
    }
});