from flask import Flask, render_template, request, jsonify
from pathlib import Path
import subprocess
import tempfile
import json
import os

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB upload limit

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_FINDINGS = [
    {
        "id": "SCR-001", "severity": "High", "category": "Hardcoded Secret",
        "file": "samples/vulnerable_app.py", "line": 8,
        "issue": "A fixed application secret is embedded in source code.",
        "impact": "If the source is exposed, attackers may be able to forge or tamper with signed session data.",
        "recommendation": "Load the secret from an environment variable or a secrets manager; rotate any exposed secret."
    },
    {
        "id": "SCR-002", "severity": "High", "category": "SQL Injection",
        "file": "samples/vulnerable_app.py", "line": 18,
        "issue": "User input is concatenated directly into an SQL query.",
        "impact": "Crafted input may alter the query and expose or modify database records.",
        "recommendation": "Use parameterized queries and validate input according to the expected data type."
    },
    {
        "id": "SCR-003", "severity": "Medium", "category": "Debug Mode Enabled",
        "file": "samples/vulnerable_app.py", "line": 29,
        "issue": "The development server is configured with debug mode enabled.",
        "impact": "Detailed error pages can disclose internal information; the interactive debugger must never be exposed publicly.",
        "recommendation": "Disable debug mode in production and use a production WSGI server."
    },
    {
        "id": "SCR-004", "severity": "Medium", "category": "Missing Input Validation",
        "file": "samples/vulnerable_app.py", "line": 15,
        "issue": "The application accepts a user-supplied username without length or format validation.",
        "impact": "Unexpected input can cause errors, resource misuse, or contribute to injection risks in downstream operations.",
        "recommendation": "Apply allowlist validation, length limits, and type checks before processing input."
    }
]


@app.route("/")
def index():
    return render_template("index.html", findings=SAMPLE_FINDINGS)


@app.get("/api/findings")
def findings():
    return jsonify(SAMPLE_FINDINGS)


@app.post("/api/scan")
def scan_file():
    uploaded = request.files.get("source")
    if not uploaded or not uploaded.filename:
        return jsonify(ok=False, message="Choose a Python (.py) file to scan."), 400
    if not uploaded.filename.lower().endswith(".py"):
        return jsonify(ok=False, message="Only .py files are accepted."), 400

    content = uploaded.read()
    if not content:
        return jsonify(ok=False, message="The uploaded file is empty."), 400
    if len(content) > 1024 * 1024:
        return jsonify(ok=False, message="File exceeds the 1 MB limit."), 400

    try:
        source_text = content.decode("utf-8")
    except UnicodeDecodeError:
        return jsonify(ok=False, message="File must be UTF-8 encoded."), 400

    # Temporary file is created outside the web root; uploaded code is never executed.
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", encoding="utf-8", delete=False) as temp:
            temp.write(source_text)
            temp_path = temp.name

        result = subprocess.run(
            ["bandit", "-f", "json", temp_path],
            capture_output=True, text=True, timeout=20, check=False
        )
        if result.returncode not in (0, 1):
            return jsonify(ok=False, message="Bandit scan failed. Check that Bandit is installed."), 500

        parsed = json.loads(result.stdout or "{}")
        results = []
        for item in parsed.get("results", []):
            results.append({
                "id": item.get("test_id", "BANDIT"),
                "severity": item.get("issue_severity", "Unknown").title(),
                "category": item.get("test_name", "Static analysis finding"),
                "file": uploaded.filename,
                "line": item.get("line_number", "-"),
                "issue": item.get("issue_text", ""),
                "impact": item.get("issue_text", ""),
                "recommendation": item.get("more_info", "Review the finding and apply the relevant secure coding control.")
            })
        metrics = parsed.get("metrics", {}).get("_totals", {})
        return jsonify(
            ok=True,
            filename=uploaded.filename,
            findings=results,
            summary={
                "high": sum(1 for x in results if x["severity"] == "High"),
                "medium": sum(1 for x in results if x["severity"] == "Medium"),
                "low": sum(1 for x in results if x["severity"] == "Low"),
                "lines": metrics.get("loc", 0)
            },
            message=f"Scan complete. Bandit reported {len(results)} issue(s)."
        )
    except subprocess.TimeoutExpired:
        return jsonify(ok=False, message="Scan timed out after 20 seconds."), 500
    except FileNotFoundError:
        return jsonify(ok=False, message="Bandit is not installed. Run: pip install -r requirements.txt"), 500
    except json.JSONDecodeError:
        return jsonify(ok=False, message="Could not parse Bandit's output."), 500
    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5002, debug=False)
