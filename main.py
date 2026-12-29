
import os
import json
import queue
import shutil
import random
import threading

from datetime import datetime
from contextlib import asynccontextmanager

import psutil

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ---------------- CONFIGURATION ----------------

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
HOME_DIR = os.path.expanduser("~")

DEFAULT_WATCH_FOLDER = os.path.join(HOME_DIR, "Downloads")
SAFE_FOLDER = os.path.join(BASE_DIR, "rdrs_safe")
DB_FILE = os.path.join(BASE_DIR, "rdrs_database", "logs.json")
SETTINGS_FILE = os.path.join(BASE_DIR, "settings.json")

os.makedirs(SAFE_FOLDER, exist_ok=True)
os.makedirs(os.path.dirname(DB_FILE), exist_ok=True)

event_queue = queue.Queue()
incidents_db = []
db_lock = threading.Lock()
observer = None


# ---------------- SETTINGS ----------------

def load_settings():
    settings = {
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
                settings.update(json.load(f))
        except (OSError, ValueError):
            pass

    return settings


def save_settings(data):
    with open(SETTINGS_FILE, "w") as f:
        json.dump(data, f, indent=4)


current_settings = load_settings()


# ---------------- DATABASE ----------------

def load_db():
    global incidents_db

    if os.path.exists(DB_FILE):
        try:
            with open(DB_FILE, "r") as f:
                incidents_db = json.load(f)
        except (OSError, ValueError):
            incidents_db = []


def save_db():
    with db_lock:
        with open(DB_FILE, "w") as f:
            json.dump(incidents_db, f, indent=4)


def log_incident(event_type, detail, severity,
                 status="Open", file_path=""):

    incident = {
        "id": f"RDRS{random.randint(1000, 9999)}",
        "type": event_type,
        "detail": detail,
        "severity": severity,
        "status": status,
        "time": datetime.now().strftime("%I:%M:%S %p"),
        "file_path": file_path
    }

    with db_lock:
        incidents_db.insert(0, incident)

        if len(incidents_db) > 50:
            incidents_db.pop()

        with open(DB_FILE, "w") as f:
            json.dump(incidents_db, f, indent=4)

    event_queue.put(incident)
    return incident


load_db()


# ---------------- MONITORING ----------------

class RansomwareWatcher(FileSystemEventHandler):

    def on_modified(self, event):
        if not event.is_directory:
            if not event.src_path.endswith(".crdownload"):
                log_incident(
                    "File Modified",
                    os.path.basename(event.src_path),
                    "Medium",
                    file_path=event.src_path
                )

    def on_created(self, event):
        if not event.is_directory:
            if not event.src_path.endswith(".crdownload"):
                log_incident(
                    "File Downloaded",
                    os.path.basename(event.src_path),
                    "Low",
                    file_path=event.src_path
                )


def start_monitoring():
    global observer

    stop_monitoring()

    watch_path = current_settings.get("watch_path")

    if watch_path and os.path.isdir(watch_path):
        observer = Observer()
        observer.schedule(
            RansomwareWatcher(),
            watch_path,
            recursive=False
        )
        observer.start()


def stop_monitoring():
    global observer

    if observer and observer.is_alive():
        observer.stop()
        observer.join(timeout=3)

    observer = None


@asynccontextmanager
async def lifespan(app):
    start_monitoring()
    yield
    stop_monitoring()


# ---------------- FASTAPI APPLICATION ----------------

app = FastAPI(
    title="RDRS Security System",
    description="Ransomware Detection and Response System",
    version="1.0.0",
    lifespan=lifespan
)

app.mount(
    "/static",
    StaticFiles(directory=os.path.join(BASE_DIR, "Dashboard", "static")),
    name="static"
)


# ---------------- DASHBOARD ----------------

@app.get("/")
def dashboard():
    return FileResponse(
        os.path.join(BASE_DIR, "Dashboard", "templates", "index.html")
    )


# ---------------- DETECTION ----------------

@app.post("/api/detect")
def run_detection():

    watch_folder = current_settings["watch_path"]

    try:
        total_items = len(os.listdir(watch_folder))
    except OSError:
        total_items = 0

    sensitivity = current_settings.get("sensitivity", "Medium")

    threshold = {
        "High": 20,
        "Medium": 50,
        "Low": 80
    }.get(sensitivity, 50)

    suspicious_process = None

    for proc in psutil.process_iter(["pid", "name"]):
        try:
            cpu = proc.cpu_percent(interval=0.1)

            if cpu > threshold:
                suspicious_process = proc.info["name"]
                break

        except (psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess):
            continue

    if suspicious_process:
        incident = log_incident(
            "Threat Detected",
            f"High CPU activity: {suspicious_process}",
            "High"
        )
    else:
        incident = None

    return {
        "message": "Scan complete",
        "incident": incident,
        "total_items": total_items
    }


# ---------------- RESPONSE ----------------

@app.post("/api/secure")
async def secure_file(request: Request):

    data = await request.json()
    file_path = data.get("file_path")

    if not file_path or not os.path.isfile(file_path):
        raise HTTPException(404, "File not found")

    watch_path = os.path.realpath(current_settings["watch_path"])
    source = os.path.realpath(file_path)

    if os.path.commonpath([watch_path, source]) != watch_path:
        raise HTTPException(403, "File is outside the monitored folder")

    filename = os.path.basename(source)
    destination = os.path.join(SAFE_FOLDER, filename)

    if os.path.exists(destination):
        raise HTTPException(409, "File already exists in secure folder")

    try:
        shutil.move(source, destination)

        log_incident(
            "Security Action",
            f"File secured: {filename}",
            "High",
            status="Resolved",
            file_path=destination
        )

        return {"success": f"Successfully secured {filename}"}

    except OSError as error:
        raise HTTPException(500, str(error))


@app.get("/api/secured_files")
def get_secured_files():

    files = []

    for filename in os.listdir(SAFE_FOLDER):
        path = os.path.join(SAFE_FOLDER, filename)

        if os.path.isfile(path):
            size = round(os.path.getsize(path) / 1024, 2)

            files.append({
                "name": filename,
                "size": f"{size} KB"
            })

    return files


@app.post("/api/delete_secure")
async def delete_secure(request: Request):

    data = await request.json()
    filename = os.path.basename(data.get("filename", ""))

    if not filename:
        raise HTTPException(400, "Invalid filename")

    path = os.path.join(SAFE_FOLDER, filename)

    if os.path.isfile(path):
        os.remove(path)
        return {"success": True}

    return {"success": False}


# ---------------- REPORTS ----------------

@app.get("/api/report")
def generate_report():

    with db_lock:
        incidents = list(incidents_db)

    threats = sum(
        1 for item in incidents
        if item["severity"] == "High"
    )

    secured = sum(
        1 for item in incidents
        if item["status"] == "Resolved"
    )

    return {
        "generated_at": datetime.now().strftime(
            "%d %b %Y, %I:%M %p"
        ),
        "stats": {
            "total_logs": len(incidents),
            "threats": threats,
            "secured": secured
        },
        "incidents": incidents[:20]
    }


# ---------------- SETTINGS ----------------

@app.get("/api/settings")
def get_settings():
    return current_settings


@app.post("/api/settings")
async def update_settings(request: Request):

    global current_settings

    data = await request.json()

    if not isinstance(data, dict):
        raise HTTPException(400, "Invalid settings")

    updated = current_settings.copy()
    updated.update(data)

    watch_path = updated.get("watch_path", "")

    if not os.path.isdir(watch_path):
        raise HTTPException(400, "Watch folder does not exist")

    current_settings = updated
    save_settings(current_settings)

    start_monitoring()

    return {"success": True}


@app.post("/api/clear_db")
def clear_db():

    global incidents_db

    with db_lock:
        incidents_db = []

        with open(DB_FILE, "w") as f:
            json.dump([], f)

    return {"success": True}


# ---------------- GENERAL APIs ----------------

@app.get("/api/events")
def get_events():

    with db_lock:
        return incidents_db[:10]


@app.get("/api/stats")
def get_stats():

    watch_folder = current_settings["watch_path"]

    try:
        total_items = len(os.listdir(watch_folder))
    except OSError:
        total_items = 0

    with db_lock:
        incidents = list(incidents_db)

    threats = sum(
        1 for item in incidents
        if item["severity"] == "High"
    )

    return {
        "files_scanned": total_items,
        "threats": threats,
        "incidents": len(incidents),
        "health": 99 if threats < 3 else 85,
        "risk_score": min(100, threats * 15)
    }


# ---------------- LIVE EVENT STREAM ----------------

@app.get("/api/stream")
def stream():

    def event_stream():

        while True:
            try:
                event = event_queue.get(timeout=1)

                yield (
                    f"data: {json.dumps(event)}\n\n"
                )

            except queue.Empty:
                yield ": keep-alive\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream"
    )
