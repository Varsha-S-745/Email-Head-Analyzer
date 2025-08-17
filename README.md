# Email-Head-Analyzer
A Flask-based tool that analyzes raw email headers to detect potential spoofing or phishing attempts.  
It parses common authentication results (SPF, DKIM, DMARC), inspects the `Received` chain, validates domain consistency, and computes a risk score with human‑readable explanations.

## Features
- Extracts and summarizes key headers: `From`, `Return-Path`, `Message-ID`, `Received`, `Authentication-Results`
- Evaluates SPF/DKIM/DMARC status from `Authentication-Results` (when present)
- Performs **basic DNS checks** via `dnspython`: DMARC policy existence, SPF record presence, MX records
- Detects common anomalies:
  - `From` domain mismatch with `Return-Path`
  - Suspicious `Message-ID` (IP-literal, wrong domain, malformed)
  - Missing or short `Received` chain
  - Private/reserved IPs in hops
- Produces an overall **risk score (0–100)** and a **verdict** with remediation tips
- JSON API (`POST /api/analyze`) for programmatic use
- Dockerfile and tests included

## Project Structure
email-header-analyzer/
├─ app.py
├─ analyzer.py
├─ utils.py
├─ requirements.txt
├─ Dockerfile
├─ docker-compose.yml
├─ templates/
│  ├─ base.html
│  ├─ index.html
│  └─ result.html
├─ static/
│  └─ app.js
├─ tests/
│  ├─ test_basic.py


## Advantages
- Security : Detects spoofing & phishing attempts via header analysis
- Lightweight : Easy to deploy, minimal dependencies (Flask, dnspython)
- Insightful : Summarizes key headers & evaluates SPF/DKIM/DMARC
- Flexible : Works with pasted headers, .eml files, or API calls
- Actionable : Provides risk score & human-readable verdict
