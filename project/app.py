from __future__ import annotations
import io
import json
from dataclasses import asdict
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash
from analyzer import parse_raw_headers, parse_eml_bytes, analyze_headers

app = Flask(__name__)
app.secret_key = "dev-secret-change-me"

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    raw = request.form.get("headers", "").strip()
    file = request.files.get("eml_file")
    headers = {}
    if file and file.filename:
        data = file.read()
        headers = parse_eml_bytes(data)
        if not headers:
            flash("Could not parse the uploaded .eml file", "error")
            return redirect(url_for("index"))
    elif raw:
        headers = parse_raw_headers(raw)
    else:
        flash("Provide raw headers or upload a .eml file.", "error")
        return redirect(url_for("index"))

    analysis = analyze_headers(headers)
    return render_template("result.html", analysis=analysis, asdict=asdict)

@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    try:
        payload = request.get_json(force=True, silent=False)
    except Exception:
        return jsonify({"error": "Invalid JSON"}), 400

    raw = (payload or {}).get("headers", "").strip()
    if not raw:
        return jsonify({"error": "Missing 'headers'"}), 400

    headers = parse_raw_headers(raw)
    analysis = analyze_headers(headers)
    # serialize CheckResult objects
    out = {
        "summary": analysis.summary,
        "checks": [asdict(c) for c in analysis.checks],
        "risk_score": analysis.risk_score,
        "verdict": analysis.verdict
    }
    return jsonify(out), 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
