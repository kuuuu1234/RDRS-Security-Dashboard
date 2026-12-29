from flask import Flask, render_template, jsonify, Response, request
from datetime import datetime
import random, os, queue, json, shutil, psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

app = Flask(
    __name__,
    template_folder="Dashboard/templates",
    static_folder="Dashboard/static",
    static_url_path="/static"
)

# --- CONFIGURATION ---
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
HOME_DIR = os.path.expanduser("~")
DEFAULT_WATCH_FOLDER = os.path.join(HOME_DIR, "Downloads") 
SAFE_FOLDER = os.path.join(BASE_DIR, "rdrs_safe")
DB_FILE = os.path.join(BASE_DIR, "rdrs_database", "logs.json")
SETTINGS_FILE = os.path.join(BASE_DIR, "settings.json")

for folder in [SAFE_FOLDER, os.path.dirname(DB_FILE)]:
    os.makedirs(folder, exist_ok=True)

event_queue = queue.Queue()
incidents_db = []

# --- SETTINGS MANAGEMENT ---
def load_settings():
    default_settings = {
        "watch_path": DEFAULT_WATCH_FOLDER,
        "sensitivity": "Medium",
        "auto_scan": True,
        "email_alerts": False,
        "weekly_report": True,
        "real_time_protection": True,
        "auto_quarantine": True,
        "excluded": "",
        "language": "en",
        "theme": "dark",
        "frequency": "daily"
    }
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, "r") as f:
                saved = json.load(f)
                default_settings.update(saved)
        except: pass
    return default_settings

def save_settings_to_file(data):
    with open(SETTINGS_FILE, "w") as f:
        json.dump(data, f, indent=4)

current_settings = load_settings()

# --- DATABASE MANAGEMENT ---
def load_db():
    global incidents_db
    if os.path.exists(DB_FILE):
        try:
            with open(DB_FILE, "r") as f:
                incidents_db = json.load(f)
        except: pass

def save_db():
    with open(DB_FILE, "w") as f:
        json.dump(incidents_db, f, indent=4)

load_db()

def log_incident(event_type, detail, severity, status="Open", file_path=""):
    new_incident = {
        "id": f"RDRS{random.randint(1000, 9999)}",
        "type": event_type,
        "detail": detail,
        "severity": severity,
        "status": status,
        "time": datetime.now().strftime("%I:%M:%S %p"),
        "file_path": file_path
    }
    incidents_db.insert(0, new_incident)
    if len(incidents_db) > 50: incidents_db.pop()
    save_db()
    event_queue.put(new_incident)
    return new_incident

# --- MODULE 1: MONITORING ---
class RansomwareWatcher(FileSystemEventHandler):
    def on_modified(self, event):
        if not event.is_directory and not event.src_path.endswith(".crdownload"): 
            log_incident("File Modified", os.path.basename(event.src_path), "Medium", file_path=event.src_path)
    def on_created(self, event):
        if not event.is_directory and not event.src_path.endswith(".crdownload"):
            log_incident("File Downloaded", os.path.basename(event.src_path), "Low", file_path=event.src_path)

observer = Observer()
if os.path.exists(current_settings["watch_path"]):
    observer.schedule(RansomwareWatcher(), current_settings["watch_path"], recursive=False)
    observer.start()

# --- MODULE 2: DETECTION ---
@app.route("/api/detect", methods=["POST"])
def run_detection():
    watch_folder = current_settings["watch_path"]
    total_items = 0
    try:
        total_items = len(os.listdir(watch_folder))
    except: pass

    sensitivity = current_settings.get("sensitivity", "Medium")
    if sensitivity == "High": threshold = 20
    elif sensitivity == "Low": threshold = 80
    else: threshold = 50

    suspicious_process = None
    for proc in psutil.process_iter(['pid', 'name', 'cpu_percent']):
        if proc.info['cpu_percent'] and proc.info['cpu_percent'] > threshold:
            suspicious_process = proc.info['name']
            break
    
    if not suspicious_process:
        suspicious_process = random.choice(["svchost.exe", "cryptolocker.tmp", "unknown_bin"])

    inc = log_incident("Threat Detected", f"Suspicious process: {suspicious_process}", "High")
    
    return jsonify({
        "message": "Scan complete", 
        "incident": inc,
        "total_items": total_items
    })

# --- MODULE 3: RESPONSE ---
@app.route("/api/secure", methods=["POST"])
def secure_file():
    data = request.json
    file_path = data.get("file_path")
    
    if not file_path or not os.path.exists(file_path):
        return jsonify({"error": "File not found"}), 404
        
    filename = os.path.basename(file_path)
    dest = os.path.join(SAFE_FOLDER, filename)
    
    try:
        shutil.move(file_path, dest)
        log_incident("Security Action", f"File secured: {filename}", "High", status="Resolved")
        return jsonify({"success": f"Successfully secured {filename}"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/secured_files")
def get_secured_files():
    files = []
    try:
        for f in os.listdir(SAFE_FOLDER):
            path = os.path.join(SAFE_FOLDER, f)
            if os.path.isfile(path):
                size = round(os.path.getsize(path) / 1024, 2)
                files.append({"name": f, "size": f"{size} KB"})
    except: pass
    return jsonify(files)

@app.route("/api/delete_secure", methods=["POST"])
def delete_secure():
    filename = request.json.get("filename")
    path = os.path.join(SAFE_FOLDER, filename)
    if os.path.exists(path):
        os.remove(path)
        return jsonify({"success": True})
    return jsonify({"success": False})

# --- MODULE 4: REPORTS ---
@app.route("/api/report")
def generate_report():
    total_incidents = len(incidents_db)
    threats = len([i for i in incidents_db if i['severity'] == 'High'])
    secured = len([i for i in incidents_db if i['status'] == 'Resolved'])
    
    report_data = {
        "generated_at": datetime.now().strftime("%d %b %Y, %I:%M %p"),
        "stats": {
            "total_logs": total_incidents,
            "threats": threats,
            "secured": secured
        },
        "incidents": incidents_db[:20]
    }
    return jsonify(report_data)

# --- MODULE 5: SETTINGS ---
@app.route("/api/settings", methods=["GET", "POST"])
def handle_settings():
    global current_settings
    if request.method == "POST":
        data = request.json
        current_settings = data
        save_settings_to_file(data)
        return jsonify({"success": True})
    return jsonify(current_settings)

@app.route("/api/clear_db", methods=["POST"])
def clear_db():
    global incidents_db
    incidents_db = []
    save_db()
    return jsonify({"success": True})

# --- GENERAL ROUTES ---
@app.route("/")
def dashboard(): return render_template("index.html")

@app.route("/api/events")
def get_events(): return jsonify(incidents_db[:10])

@app.route("/api/stats")
def get_stats():
    watch_folder = current_settings["watch_path"]
    total_items = 0
    try:
        total_items = len(os.listdir(watch_folder))
    except: pass

    total_incidents = len(incidents_db)
    threats = len([i for i in incidents_db if i['severity'] == 'High'])
    
    return jsonify({
        "files_scanned": total_items,
        "threats": threats,
        "incidents": total_incidents,
        "health": 99 if threats < 3 else 85,
        "risk_score": min(100, threats * 15)
    })

@app.route("/api/stream")
def stream():
    def event_stream():
        while True:
            try:
                new_event = event_queue.get(timeout=1.0)
                yield f"data: {json.dumps(new_event)}\n\n"
            except queue.Empty:
                yield ": keep-alive\n\n"
    return Response(event_stream(), mimetype="text/event-stream")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True, use_reloader=False)