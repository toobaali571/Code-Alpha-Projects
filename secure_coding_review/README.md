# Secure Coding Review — Python/Flask

## Project contents
- `app.py`: Flask review dashboard and Bandit upload-scan endpoint.
- `templates/index.html`: responsive frontend.
- `samples/vulnerable_app.py`: intentionally vulnerable training target; do not deploy.
- `samples/secure_app.py`: remediated reference implementation.
- `reports/secure_coding_review_report.md`: findings, impact, severity, recommendations, and remediation plan.

## Setup
Python 3.10+ is recommended.

```bash
python -m venv .venv
```

Windows:
```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Linux/Kali:
```bash
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5002`.

## Use
1. Review the four documented findings for the included vulnerable sample.
2. Upload a Python `.py` file to run Bandit static analysis.
3. Review the remediation guidance in the report and compare the vulnerable and secure samples.

Uploaded code is written to a temporary file and scanned; it is not executed by this application. The upload is limited to 1 MB. Do not upload confidential code or secrets.
## Screenshots

### Screenshot 1
![Screenshot 1](screenshots/screenshot1.png)

### Screenshot 2
![Screenshot 2](screenshots/screenshot2.png)
## Important
This is an educational secure-code-review tool, not a complete SAST product. Bandit may produce false positives or miss issues. Manual review and testing remain necessary. The vulnerable sample is deliberately unsafe and must not be deployed.
