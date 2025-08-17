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

# Purpose
The purpose of the **Email Header Analyzer** project is to provide a simple yet effective tool for analyzing raw email headers in order to detect signs of spoofing, phishing, and other malicious activities.
It helps users (security teams, system admins, or individuals) quickly understand hidden technical details in email headers without deep expertise.
By parsing headers and evaluating SPF, DKIM, and DMARC along with DNS checks, the tool highlights anomalies that could indicate forged senders or compromised email flows.
It serves as a lightweight email security assistant, bridging the gap between complex email authentication standards and user-friendly security insights.

## Advantages
- Security : Detects spoofing & phishing attempts via header analysis
- Lightweight : Easy to deploy, minimal dependencies (Flask, dnspython)
- Insightful : Summarizes key headers & evaluates SPF/DKIM/DMARC
- Flexible : Works with pasted headers, .eml files, or API calls
- Actionable : Provides risk score & human-readable verdict
