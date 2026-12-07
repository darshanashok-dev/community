# Cybersecurity Awareness Platform for Phishing, Digital Arrest Scams, and Malicious Applications

A locally runnable, privacy-conscious Flask web application built as an academic community project (Department of Computer Science & Engineering, RNS Institute of Technology, Bengaluru).

## Project Overview

The platform helps the general public:
- Identify contextual phishing and digital-arrest indicators in SMS, WhatsApp, and email messages (`0–100` explainable weighted score).
- Inspect suspicious HTTP/HTTPS URLs strictly as text—without ever visiting, opening, or following redirects—with optional explicit opt-in Google Safe Browsing API v5 (4-byte SHA-256 hash-prefix) and registrable-domain RDAP lookups.
- Recognise digital-arrest coercion tactics via an interactive call checklist.
- Follow calm, ordered after-scam recovery steps (`1930`, `cybercrime.gov.in`, bank contact, evidence preservation).
- Understand sensitive Android special-access permissions (educational guidance only; no APK scanning or malware classification).
- Practice with 6 short scenario-based lessons, an 8-question interactive quiz, and verified official reporting links.

> **Advisory Disclaimer:** All scores and indicators are educational aids—not calibrated probabilities—and never prove that any message, URL, caller, or application is safe.

## Technology Stack

- **Frontend:** HTML5, CSS3, Vanilla JavaScript (no external CDNs or UI frameworks)
- **Backend:** Python 3.10+ (tested on 3.14), Flask 3.1.3, python-dotenv 1.2.4, Requests 2.34.2, publicsuffix2 2.20191221 (offline PSL)
- **Static Storage:** SQLite (`app/database/content.db`, generated on startup) and JSON (`app/database/*.json`) for rules, lessons, permissions, and quiz questions only
- **External Integrations (Opt-In Only):** Google Safe Browsing API v5 (`hashes:search`), ICANN RDAP (`rdap.org`)

## Repository Structure

```text
project/
├── app/
│   ├── __init__.py
│   ├── database/
│   │   ├── __init__.py
│   │   ├── android_permissions.json
│   │   ├── content_store.py
│   │   ├── digital_arrest_checklist.json
│   │   ├── learning_content.json
│   │   ├── message_rules.json
│   │   └── url_rules.json
│   ├── routes/
│   │   ├── __init__.py
│   │   ├── analyzer.py
│   │   └── main.py
│   ├── services/
│   │   ├── __init__.py
│   │   ├── digital_arrest_service.py
│   │   ├── learning_service.py
│   │   ├── message_analyser.py
│   │   ├── rate_limiter.py
│   │   ├── reputation_client.py
│   │   └── url_analyser.py
│   ├── static/
│   │   ├── css/styles.css
│   │   ├── images/shield.svg
│   │   └── js/ (after_scam.js, learning.js, main.js, message_analyser.js, url_analyser.js)
│   └── templates/ (base.html, components.html, errors/, and module pages)
├── evaluation/
│   ├── DATASET_PROTOCOL.md
│   ├── USABILITY_STUDY_PROTOCOL.md
│   ├── analyze_usability.py
│   ├── annotation_template.csv
│   ├── dataset_validator.py
│   ├── evaluate_detection.py
│   ├── split_dataset.py
│   ├── synthetic_smoke_samples.csv
│   └── usability_questionnaire_template.csv
├── references/README.md
├── tests/ (test_phase1_app.py .. test_phase7_end_to_end.py, test_improvements_qa.py, test_uiux_redesign.py)
├── config.py
├── requirements.txt
├── .env.example
├── .gitignore
├── run.py
├── API_CONFIGURATION.md
├── DEMO_GUIDE.md
├── FINAL_PROJECT_REPORT.md
├── PRIVACY_AND_SECURITY.md
├── PROJECT_ARCHITECTURE.md
├── SECURITY_AUDIT_PHASE6.md
├── TESTING_AND_EVALUATION.md
├── UI_UX_AUDIT_PHASE1.md
└── community_project_ppt_updated.pptx
```

## Local Installation & Execution (Linux)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Generate a local `SECRET_KEY` and place it in `.env` (keep `FLASK_DEBUG=0`):

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

*(Optional)* Add a non-commercial `SAFE_BROWSING_API_KEY` to `.env` for live Google Safe Browsing v5 lookups (see [API_CONFIGURATION.md](API_CONFIGURATION.md)).

Start the application locally:

```bash
source .venv/bin/activate
python run.py
```

Open `http://127.0.0.1:5000` in your browser. Do not deploy publicly without HTTPS reverse-proxy termination.

## Testing & Evaluation Commands

```bash
source .venv/bin/activate
pip check
pytest -v
python evaluation/split_dataset.py --input evaluation/synthetic_smoke_samples.csv --out-dir /tmp/eval_splits --mode synthetic-smoke
python evaluation/evaluate_detection.py --input evaluation/synthetic_smoke_samples.csv --mode synthetic-smoke --threshold 31
```

## Verification & Evaluation Status

- **Automated Tests:** `95 passed` (`pytest -v`, zero warnings), plus headless Chromium CDP verification across 5 viewports (`1440x900`, `1920x1080`, `768x1024`, `390x844`, `360x800`) and all interactive flows with zero console/network errors or horizontal overflow.
- **Dependency Check:** `pip check` clean (`No broken requirements found.`); online `.venv/bin/pip-audit --strict` on `2026-11-27` clean (`No known vulnerabilities found`).
- **Pending Human Academic Steps:**
  1. Optional live Google Safe Browsing v5 test after adding `SAFE_BROWSING_API_KEY` to `.env`.
  2. Collecting, redacting, and independently annotating (two annotators) 300+ genuine messages (including 100+ genuine bank/UPI/delivery notifications) using [evaluation/annotation_template.csv](evaluation/annotation_template.csv), then running the frozen held-out evaluation.
  3. Conducting the voluntary 20–30 participant usability study per [evaluation/USABILITY_STUDY_PROTOCOL.md](evaluation/USABILITY_STUDY_PROTOCOL.md).

## Documentation Index

- [PROJECT_ARCHITECTURE.md](PROJECT_ARCHITECTURE.md) — System design, module structure, and Mermaid architecture diagram
- [PRIVACY_AND_SECURITY.md](PRIVACY_AND_SECURITY.md) — Transient processing, privacy reduction, security headers, and Task 4 audit findings
- [API_CONFIGURATION.md](API_CONFIGURATION.md) — Environment variables, Google Safe Browsing v5, and RDAP setup
- [TESTING_AND_EVALUATION.md](TESTING_AND_EVALUATION.md) — Automated test suite, dataset protocol, and synthetic smoke evaluation results
- [DEMO_GUIDE.md](DEMO_GUIDE.md) — 10-step academic demonstration script with fictional inputs
- [SECURITY_AUDIT_PHASE6.md](SECURITY_AUDIT_PHASE6.md) — Phase 6 security, dependency, and accessibility review
- [UI_UX_AUDIT_PHASE1.md](UI_UX_AUDIT_PHASE1.md) — UI/UX design audit, design system tokens, and responsive verification summary
- [FINAL_PROJECT_REPORT.md](FINAL_PROJECT_REPORT.md) — Final academic project report (23 sections, diagrams, honest pending markers)
- [community_project_ppt_updated.pptx](community_project_ppt_updated.pptx) — Updated 22-slide final review & viva presentation

## Known Limitations

- English is the only supported language; Hindi, Kannada, and code-mixed scam wording may not match rules.
- Novel phishing wording can score `0–30`; `"No known red flags"` never proves safety.
- Shortened URLs are never expanded and remain labelled `"Destination not verified"`.
- Google Safe Browsing v5 requires a non-commercial API key and external network access; missing or unavailable services display `"Reputation information unavailable"`.
- Formal evaluation on 300+ genuine de-identified messages and a 20–30 participant usability study remain pending human execution.
