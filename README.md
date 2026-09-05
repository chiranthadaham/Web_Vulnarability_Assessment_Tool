# Web Vulnerability Detector

A modular web vulnerability detection tool designed to identify common security weaknesses in web applications. The project is developed as a university cybersecurity project with a focus on automated web crawling, vulnerability detection, verification, risk assessment, and reporting.

> **Disclaimer:** This tool is intended for authorized security testing, educational environments, and systems you have explicit permission to assess.

---

## Project Workflow

```text
                    USER
                     │
                     ▼
              Enter Target URL
                     │
                     ▼
             Target Validator
                     │
                     ▼
                Web Crawler
                     │
                     ▼
             HTTP Request Engine
                     │
          ┌──────────┼──────────┐
          ▼          ▼          ▼
         XSS        SQLi     Security
       Detector   Detector   Detector
          │          │          │
          └──────────┼──────────┘
                     ▼
              Vulnerability
                 Verifier
                     │
                     ▼
              Finding Manager
                     │
                     ▼
              Report Generator
                     │
                     ▼
                Final Report
```

---

## Core Modules

The application is divided into 10 core modules:

| #  | Module                     | Description                                             |
| -- | -------------------------- | ------------------------------------------------------- |
| 1  | **Main Controller**        | Coordinates the complete scanning process               |
| 2  | **Target Validator**       | Validates the target URL and checks availability        |
| 3  | **HTTP Request Engine**    | Handles HTTP/HTTPS communication                        |
| 4  | **Web Crawler**            | Discovers URLs, forms, and parameters                   |
| 5  | **Security Detector**      | Detects security configuration weaknesses               |
| 6  | **XSS Detector**           | Detects potential reflected XSS vulnerabilities         |
| 7  | **SQL Injection Detector** | Detects potential SQL injection vulnerabilities         |
| 8  | **Vulnerability Verifier** | Verifies potential findings and reduces false positives |
| 9  | **Finding Manager**        | Stores, manages, and prioritizes vulnerability findings |
| 10 | **Report Generator**       | Generates the final vulnerability assessment report     |

---

# Development Plan

## Phase 1 — Project Setup

* Create the project repository.
* Set up the Python environment.
* Create the project directory structure.
* Install required dependencies.
* Set up Git and `.gitignore`.
* Create the initial application configuration.

### Initial structure

```text
WebVulnerabilityScanner/
│
├── main.py
│
├── modules/
│   ├── target_validator.py
│   ├── crawler.py
│   ├── http_engine.py
│   ├── xss_detector.py
│   ├── sqli_detector.py
│   ├── security_detector.py
│   ├── verifier.py
│   ├── finding_manager.py
│   └── report_generator.py
│
├── database/
│   └── scanner.db
│
├── web/
│   ├── index.html
│   ├── style.css
│   └── script.js
│
├── reports/
│
├── requirements.txt
└── README.md
```

---

## Phase 2 — Target Validator

**File:** `target_validator.py`

The Target Validator is the first module executed during a scan.

### Responsibilities

* Validate URL format.
* Check HTTP/HTTPS protocol.
* Resolve the hostname.
* Check whether the target is reachable.
* Check the HTTP response.
* Return the validation result to the Main Controller.

### Workflow

```text
Target URL
    │
    ▼
URL Validation
    │
    ▼
DNS Resolution
    │
    ▼
Server Connection
    │
    ▼
HTTP Response
    │
    ▼
Valid Target / Invalid Target
```

---

## Phase 3 — HTTP Request Engine

**File:** `http_engine.py`

Provides a common interface for sending requests to the target.

### Responsibilities

* Send GET requests.
* Send POST requests.
* Handle HTTP headers.
* Handle cookies.
* Handle redirects.
* Configure request timeouts.
* Return responses to other modules.

All vulnerability detectors should use the HTTP Request Engine instead of implementing their own HTTP communication.

---

## Phase 4 — Web Crawler

**File:** `crawler.py`

The crawler discovers the target application's attack surface.

### Responsibilities

* Start from the validated target URL.
* Discover links.
* Discover forms.
* Discover parameters.
* Track visited URLs.
* Avoid duplicate URLs.
* Restrict crawling to the authorized target scope.
* Apply crawl depth and request limits.

### Example

```text
https://target.test/
       │
       ├── /login
       ├── /products
       ├── /search?q=test
       ├── /contact
       └── /about
```

The crawler provides discovered URLs, forms, and parameters to the vulnerability detectors.

---

# Phase 5 — Security Detector

**File:** `security_detector.py`

Performs passive security checks without attempting to exploit vulnerabilities.

### Checks

* Security headers.
* Cookie security attributes.
* HTTPS usage.
* Basic information disclosure.
* Directory listing indicators.

### Example

```text
Missing Security Header
-----------------------
Header: Content-Security-Policy
Severity: Medium
```

---

# Phase 6 — XSS Detector

**File:** `xss_detector.py`

Detects potential **reflected Cross-Site Scripting (XSS)** vulnerabilities.

### Workflow

```text
Discover Parameter
       │
       ▼
Send Controlled Test
       │
       ▼
Analyze Response
       │
       ▼
Check Reflection Context
       │
       ▼
Potential XSS Finding
       │
       ▼
Verification
```

The detector should analyze how user-controlled input is reflected rather than simply searching for the input string in the response.

---

# Phase 7 — SQL Injection Detector

**File:** `sqli_detector.py`

Detects potential SQL injection vulnerabilities.

### Workflow

```text
Discover Parameter
       │
       ▼
Baseline Request
       │
       ▼
Controlled SQL Tests
       │
       ▼
Compare Responses
       │
       ▼
Analyze Database Error / Behavior
       │
       ▼
Potential SQLi Finding
       │
       ▼
Verification
```

The detector should compare responses and use multiple indicators to reduce false positives.

---

# Phase 8 — Vulnerability Verifier

**File:** `verifier.py`

The verifier confirms potential vulnerabilities identified by the detection modules.

### Purpose

Instead of:

```text
Test → Vulnerable
```

the application uses:

```text
Test
 ↓
Potential Finding
 ↓
Verification
 ↓
Confirmed / Rejected
```

### Verification results

```text
Confirmed
Potential
Rejected
```

Each finding should also receive a confidence level:

```text
High
Medium
Low
```

This module is important for reducing false-positive results.

---

# Phase 9 — Finding Manager

**File:** `finding_manager.py`

Manages all verified vulnerability findings.

### Finding information

Each finding should contain:

```text
Finding ID
Scan ID
URL
HTTP Method
Parameter
Vulnerability Type
Severity
Confidence
Description
Evidence
Recommendation
Timestamp
Status
```

### Example

```text
Finding #001

Type: Reflected XSS
URL: /search
Parameter: q
Severity: High
Confidence: High
Status: Confirmed
```

---

# Phase 10 — Report Generator

**File:** `report_generator.py`

Generates the final vulnerability assessment report.

### Report contents

```text
1. Executive Summary
2. Target Information
3. Scan Information
4. Scan Methodology
5. Vulnerability Summary
6. Detailed Findings
7. Risk Assessment
8. Recommendations
9. Limitations
10. Conclusion
```

The first implementation can generate an HTML report. PDF generation can be added afterward.

---

# Phase 11 — Database

The application will use **SQLite** to store scan information and findings.

### Main tables

```text
Scans
 ├── id
 ├── target
 ├── start_time
 ├── end_time
 └── status

URLs
 ├── id
 ├── scan_id
 ├── url
 └── method

Parameters
 ├── id
 ├── url_id
 ├── name
 └── value

Findings
 ├── id
 ├── scan_id
 ├── url
 ├── parameter
 ├── type
 ├── severity
 ├── confidence
 ├── description
 ├── evidence
 └── recommendation
```

---

# Phase 12 — Web Interface

A simple web interface will be developed using:

* HTML
* CSS
* JavaScript
* Flask

### Main screen

```text
┌────────────────────────────────────────┐
│       WEB VULNERABILITY DETECTOR       │
├────────────────────────────────────────┤
│                                        │
│ Target URL                             │
│ ┌────────────────────────────────────┐ │
│ │ https://target.test                │ │
│ └────────────────────────────────────┘ │
│                                        │
│             [ START SCAN ]             │
│                                        │
└────────────────────────────────────────┘
```

### Results screen

```text
SCAN COMPLETED

Target: target.test

URLs Crawled:       42
Parameters Found:   17
Vulnerabilities:     8

Critical:            1
High:                2
Medium:              3
Low:                 2

[ VIEW FINDINGS ]
[ GENERATE REPORT ]
```

---

# Phase 13 — Integration

Once individual modules work independently, connect them through `main.py`.

### Final execution flow

```text
main.py
   │
   ▼
Target Validator
   │
   ▼
Web Crawler
   │
   ▼
HTTP Request Engine
   │
   ├──────────────┬──────────────┐
   ▼              ▼              ▼
Security         XSS            SQLi
Detector       Detector        Detector
   │              │              │
   └──────────────┼──────────────┘
                  ▼
             Verifier
                  │
                  ▼
           Finding Manager
                  │
                  ▼
          Report Generator
```

---

# Phase 14 — Testing

The scanner should be tested using **authorized, intentionally vulnerable applications**.

Recommended test environments include:

* OWASP Juice Shop
* DVWA
* WebGoat
* A custom vulnerable web application

### Test cases

| Test                      | Expected Result      |
| ------------------------- | -------------------- |
| Valid URL                 | Target accepted      |
| Invalid URL               | Target rejected      |
| Unreachable target        | Scan stopped         |
| Website links             | Discovered           |
| Forms                     | Discovered           |
| Parameters                | Discovered           |
| Missing security header   | Detected             |
| Weak cookie configuration | Detected             |
| Reflected XSS             | Detected             |
| SQL Injection             | Detected             |
| False positive            | Rejected by verifier |
| Report generation         | Successful           |

---

# Phase 15 — Evaluation

The completed system will be evaluated using:

### Detection Rate

```text
Detection Rate =
True Positives / Actual Vulnerabilities × 100
```

### False Positive Rate

```text
False Positive Rate =
False Positives / Total Findings × 100
```

### Other measurements

* Scan completion time.
* Number of URLs discovered.
* Number of parameters discovered.
* Number of vulnerabilities detected.
* Accuracy of severity classification.
* Report generation time.

---

# Recommended Development Order

The modules should be developed in this order:

```text
1. Project Setup
       ↓
2. Target Validator
       ↓
3. HTTP Request Engine
       ↓
4. Web Crawler
       ↓
5. Security Detector
       ↓
6. XSS Detector
       ↓
7. SQL Injection Detector
       ↓
8. Vulnerability Verifier
       ↓
9. Finding Manager + Database
       ↓
10. Report Generator
       ↓
11. Flask Backend
       ↓
12. Web Interface
       ↓
13. Module Integration
       ↓
14. Testing
       ↓
15. Final Documentation
```

---

## Future Improvements

After the core system is completed, additional features can be considered:

* CSRF detection
* Path traversal detection
* Open redirect detection
* JavaScript endpoint discovery
* Authentication testing
* CVSS scoring
* OWASP Top 10 mapping
* CWE mapping
* Scheduled scans
* Scan history
* PDF reports
* Advanced crawling
* Multi-user support

These features are **not required for the initial version** and should only be added after the core scanner is stable.

---

## Final MVP

The minimum working version of the project should be able to:

```text
✓ Accept a target URL
✓ Validate the target
✓ Crawl the web application
✓ Discover URLs
✓ Discover forms and parameters
✓ Analyze security configuration
✓ Detect reflected XSS
✓ Detect SQL injection
✓ Verify findings
✓ Assign severity/confidence
✓ Store findings
✓ Display results
✓ Generate a report
```

The goal is to build a **small but reliable scanner first**, then expand its capabilities once the core functionality is working.
