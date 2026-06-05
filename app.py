"""
app.py — Security Scanner Web App
Flask backend: scan orchestration, SSE live feed, PDF download, Docs, Reports.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import json
import queue
import threading
import time
import uuid
from urllib.parse import urlparse

from flask import (
    Flask, render_template, request, jsonify,
    Response, send_file, abort,
)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.urandom(24)

# ── In-memory scan store ──────────────────────────────────────────────────────
SCANS:  dict = {}   # scan_id -> scan dict
QUEUES: dict = {}   # scan_id -> queue.Queue  (SSE streaming)


# ─────────────────────────────────────────────────────────────────────────────
# Summary helper
# ─────────────────────────────────────────────────────────────────────────────

def _summary(results):
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in results:
        sev = r.get("severity", "info")
        if sev in by_sev:
            by_sev[sev] += 1
    return {
        "total":      len(results),
        "vulnerable": sum(1 for r in results if r.get("status") == "vulnerable"),
        "exposed":    sum(1 for r in results if r.get("status") == "exposed"),
        "safe":       sum(1 for r in results if r.get("status") == "safe"),
        "info_count": sum(1 for r in results if r.get("status") == "info"),
        "by_severity": by_sev,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Scanner worker
# ─────────────────────────────────────────────────────────────────────────────

def _run_scan(scan_id: str, target_url: str):
    q = QUEUES[scan_id]

    def emit(event_type: str, data: dict):
        q.put({"event": event_type, "data": data})

    def log(msg: str, level: str = "info"):
        entry = {"msg": msg, "level": level, "ts": time.strftime("%H:%M:%S")}
        SCANS[scan_id]["log"].append(entry)
        emit("log", entry)

    SCANS[scan_id]["status"] = "running"
    all_results = []

    try:
        from tests.test_http_methods import run as run_http
        from tests.test_sqli        import run as run_sqli
        from tests.test_xss         import run as run_xss
        from tests.test_auth        import run as run_auth
        from tests.test_lfi         import run as run_lfi
        from tests.test_headers     import run as run_headers
        from tests.test_api         import run as run_api

        modules = [
            ("HTTP Methods & Security Headers", run_http),
            ("SQL Injection",                   run_sqli),
            ("Cross-Site Scripting (XSS)",      run_xss),
            ("Authentication & Access Control", run_auth),
            ("Path Traversal / LFI",            run_lfi),
            ("Header Injection & Redirects",    run_headers),
            ("API Security (OWASP Top 10)",     run_api),
        ]

        emit("start", {"target": target_url, "total_modules": len(modules)})
        log(f"Scan started — target: {target_url}")

        for idx, (name, fn) in enumerate(modules, 1):
            log(f"[{idx}/{len(modules)}] {name}")
            emit("module_start", {"name": name, "idx": idx})
            try:
                results = fn(target_url)
                all_results.extend(results)
                issues = sum(1 for r in results if r["status"] in ("vulnerable", "exposed"))
                emit("module_done", {
                    "name": name, "idx": idx,
                    "findings": len(results), "issues": issues,
                })
                if issues:
                    log(f"  ↳ {issues} issue(s) found", "warn")
                else:
                    log(f"  ↳ clean", "ok")
                for r in results:
                    emit("finding", r)
            except Exception as exc:
                log(f"  ↳ ERROR: {exc}", "error")
                emit("module_error", {"name": name, "error": str(exc)})

        SCANS[scan_id]["results"] = all_results
        SCANS[scan_id]["status"]  = "done"
        summary = _summary(all_results)
        emit("done", {"summary": summary})
        log(f"Scan complete — {len(all_results)} findings", "ok")

    except Exception as exc:
        SCANS[scan_id]["status"] = "error"
        SCANS[scan_id]["error"]  = str(exc)
        emit("error", {"message": str(exc)})
        log(f"Fatal error: {exc}", "error")

    finally:
        q.put(None)  # sentinel — close SSE


# ─────────────────────────────────────────────────────────────────────────────
# Page routes
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/docs")
def docs():
    return render_template("docs.html")


@app.route("/reports")
def reports():
    return render_template("reports.html")


# ─────────────────────────────────────────────────────────────────────────────
# API routes
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/api/scan", methods=["POST"])
def start_scan():
    data   = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    if not target:
        return jsonify({"error": "Target URL is required"}), 400

    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    try:
        parsed = urlparse(target)
        if not parsed.netloc:
            raise ValueError("Invalid URL")
    except Exception:
        return jsonify({"error": "Invalid URL"}), 400

    scan_id = str(uuid.uuid4())
    SCANS[scan_id] = {
        "id":      scan_id,
        "target":  target,
        "status":  "queued",
        "results": [],
        "log":     [],
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    QUEUES[scan_id] = queue.Queue()

    thread = threading.Thread(
        target=_run_scan, args=(scan_id, target), daemon=True
    )
    thread.start()

    return jsonify({"scan_id": scan_id})


@app.route("/api/scan/<scan_id>/stream")
def stream(scan_id):
    if scan_id not in SCANS:
        abort(404)

    def generate():
        q = QUEUES.get(scan_id)
        if not q:
            return
        while True:
            item = q.get()
            if item is None:
                yield "event: close\ndata: {}\n\n"
                break
            yield f"event: {item['event']}\ndata: {json.dumps(item['data'])}\n\n"

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.route("/api/scan/<scan_id>")
def get_scan(scan_id):
    if scan_id not in SCANS:
        abort(404)
    scan = SCANS[scan_id]
    return jsonify({
        "id":      scan["id"],
        "target":  scan["target"],
        "status":  scan["status"],
        "started": scan["started"],
        "summary": _summary(scan["results"]),
        "results": scan["results"],
    })


@app.route("/api/scans")
def list_scans():
    """Return summary of all completed scans (for the Reports page)."""
    scans = []
    for scan in SCANS.values():
        if scan["status"] == "done":
            scans.append({
                "id":      scan["id"],
                "target":  scan["target"],
                "status":  scan["status"],
                "started": scan["started"],
                "summary": _summary(scan["results"]),
                "results": scan["results"],
            })
    # newest first
    scans.sort(key=lambda s: s["started"], reverse=True)
    return jsonify(scans)


@app.route("/api/scan/<scan_id>/pdf")
def download_pdf(scan_id):
    if scan_id not in SCANS:
        abort(404)
    scan = SCANS[scan_id]
    if scan["status"] != "done":
        return jsonify({"error": "Scan not complete yet"}), 400

    from pdf_report import generate_pdf
    pdf_path = generate_pdf(scan["results"], scan["target"], scan_id)
    host     = urlparse(scan["target"]).netloc.replace(":", "_")
    filename = f"pentest_{host}_{time.strftime('%Y%m%d')}.pdf"
    return send_file(pdf_path, as_attachment=True,
                     download_name=filename, mimetype="application/pdf")


# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n  ┌─────────────────────────────────────────┐")
    print("  │  PentestKit — Security Scanner v2.0     │")
    print("  │  http://localhost:5000                   │")
    print("  └─────────────────────────────────────────┘\n")
    app.run(debug=False, host="0.0.0.0", port=5000, threaded=True)
