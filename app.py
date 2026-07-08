#!/usr/bin/env python3
import base64
import binascii
import logging
import os
import secrets
import shlex
import subprocess
import time
from datetime import datetime, timezone

from dotenv import load_dotenv
from flask import Flask, jsonify, request

load_dotenv()

BASIC_AUTH_USER = os.getenv("BASIC_AUTH_USER", "")
BASIC_AUTH_PASSWORD = os.getenv("BASIC_AUTH_PASSWORD", "")
DUMP_DIR = os.getenv("DUMP_DIR", "/var/tmp/tcpdumps")
DUMP_DURATION_SECONDS = int(os.getenv("DUMP_DURATION_SECONDS", "180"))
COOLDOWN_SECONDS = int(os.getenv("COOLDOWN_SECONDS", "240"))
RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "7"))
TCPDUMP_BIN = os.getenv("TCPDUMP_BIN", "/usr/bin/tcpdump")
TCPDUMP_INTERFACE = os.getenv("TCPDUMP_INTERFACE", "any")
TCPDUMP_FILTER = os.getenv("TCPDUMP_FILTER", "")
LOCK_FILE = os.getenv("LOCK_FILE", os.path.join(DUMP_DIR, "webhook_dump.lock"))

app = Flask(__name__)
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(message)s",
)


def check_basic_auth():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Basic "):
        return False

    try:
        encoded = auth_header.split(" ", 1)[1]
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
        username, password = decoded.split(":", 1)
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False

    return (
        secrets.compare_digest(username, BASIC_AUTH_USER)
        and secrets.compare_digest(password, BASIC_AUTH_PASSWORD)
    )


def acquire_lock():
    while True:
        now = time.time()
        try:
            fd = os.open(LOCK_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w") as lock:
                lock.write(str(now))
            return True, 0
        except FileExistsError:
            try:
                age = now - os.path.getmtime(LOCK_FILE)
            except FileNotFoundError:
                continue

            if age < COOLDOWN_SECONDS:
                return False, max(1, int(COOLDOWN_SECONDS - age))

            try:
                os.remove(LOCK_FILE)
            except FileNotFoundError:
                continue


def cleanup_old_dumps():
    cutoff = time.time() - RETENTION_DAYS * 86400
    removed = 0

    with os.scandir(DUMP_DIR) as entries:
        for entry in entries:
            if not entry.is_file(follow_symlinks=False):
                continue
            if not entry.name.startswith("dump_") or not entry.name.endswith(".pcap"):
                continue
            try:
                if entry.stat(follow_symlinks=False).st_mtime < cutoff:
                    os.remove(entry.path)
                    removed += 1
            except FileNotFoundError:
                continue
            except OSError:
                logging.exception("Could not remove old dump %s", entry.path)

    if removed:
        logging.info("Removed %d old dump(s)", removed)


def build_command(filename):
    command = [
        "timeout",
        f"{DUMP_DURATION_SECONDS}s",
        TCPDUMP_BIN,
        "-i",
        TCPDUMP_INTERFACE,
        "-s",
        "0",
        "-w",
        filename,
    ]
    if TCPDUMP_FILTER:
        command.extend(shlex.split(TCPDUMP_FILTER))
    return command


@app.get("/health")
def health():
    return jsonify({"status": "OK"})


@app.post("/webhook")
def webhook():
    if not BASIC_AUTH_USER or not BASIC_AUTH_PASSWORD:
        logging.error("Basic authentication is not configured")
        return jsonify({"error": "Server is not configured"}), 500

    if not check_basic_auth():
        logging.warning("Unauthorized request from %s", request.remote_addr)
        return (
            jsonify({"error": "Unauthorized"}),
            401,
            {"WWW-Authenticate": 'Basic realm="Grafana webhook"'},
        )

    os.makedirs(DUMP_DIR, mode=0o750, exist_ok=True)
    cleanup_old_dumps()

    locked, retry_after = acquire_lock()
    if not locked:
        return (
            jsonify({"error": "Rate limited", "retry_after_seconds": retry_after}),
            429,
            {"Retry-After": str(retry_after)},
        )

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(DUMP_DIR, f"dump_{timestamp}.pcap")

    try:
        result = subprocess.run(
            build_command(filename),
            timeout=DUMP_DURATION_SECONDS + 30,
            capture_output=True,
            text=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logging.error("tcpdump process exceeded its timeout")
        return jsonify({"error": "Capture timed out"}), 500
    except OSError:
        logging.exception("Could not start tcpdump")
        return jsonify({"error": "Could not start capture"}), 500

    if result.returncode not in (0, 124):
        logging.error("tcpdump failed with code %d: %s", result.returncode, result.stderr)
        return jsonify({"error": "Capture failed"}), 500

    logging.info("Capture saved to %s", filename)
    return jsonify({"status": "OK", "file": filename})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
