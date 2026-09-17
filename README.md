# Web Vulnerability Detector

A modular web application security scanner designed for authorized security testing, university research, and controlled laboratory environments.

The system crawls a web application, identifies its attack surface, analyzes security weaknesses, verifies potential findings, calculates risk, and generates a consolidated security report.

The project is inspired by the general coverage of modern website vulnerability scanners such as VulnWatch, including injection flaws, cross-site scripting, authentication weaknesses, security misconfiguration, exposed components, known CVEs, TLS weaknesses, exposed administrative endpoints, and WordPress-related security checks.

> **Important:** Only scan websites that you own or have explicit permission to test. The project must be tested against intentionally vulnerable applications or authorized university lab systems.

---

# 1. Project Objectives

The main objectives are:

* Discover web application pages, links, forms, parameters, APIs, and JavaScript endpoints.
* Identify common web application vulnerabilities.
* Detect security misconfigurations and weak security controls.
* Detect outdated technologies and publicly known vulnerabilities where reliable version information is available.
* Verify potential findings to reduce false positives.
* Assign severity and risk levels.
* Store scan results in a structured database.
* Generate an HTML or PDF vulnerability assessment report.
* Provide a simple web dashboard for starting scans and viewing results.

---

# 2. System Architecture

```text
                         USER
                          |
                          v
                 Web Dashboard / CLI
                          |
                          v
                  Main Controller
                          |
                          v
                  Target Validator
                          |
                          v
                   Scope Manager
                          |
                          v
                 HTTP Request Engine
                          |
                          v
                     Web Crawler
                          |
          +---------------+---------------+
          |               |               |
          v               v               v
       URLs          Parameters         Forms
          |               |               |
          +---------------+---------------+
                          |
                          v
                Discovery Analysis Layer
                          |
        +-----------------+------------------+
        |                 |                  |
        v                 v                  v
   JS Analyzer      Technology Detector   Endpoint Analyzer
        |                 |                  |
        +-----------------+------------------+
                          |
                          v
                Vulnerability Detectors
                          |
   +----------+----------+----------+----------+
   |          |          |          |          |
   v          v          v          v          v
  XSS        SQLi       CSRF      SSRF      Auth
   |          |          |          |          |
   +----------+----------+----------+----------+
                          |
   +----------+----------+----------+----------+
   |          |          |          |          |
   v          v          v          v          v
Open Redirect Path      File       Command    Access
             Traversal  Inclusion  Injection  Control
                          |
   +----------+----------+----------+----------+
   |          |          |          |          |
   v          v          v          v          v
 Security    Sensitive   Exposed    Outdated   WordPress
 Config      Data        Endpoints  Components Detector
                          |
                          v
                     Vulnerability
                       Verifier
                          |
                          v
                   Risk Assessment
                          |
                          v
                    Finding Manager
                          |
                          v
                    Report Generator
                          |
                          v
                  Database / Dashboard
```

---

# 3. Core Modules

## A. Application and Discovery Modules

| Module              | File                     | Purpose                                                                   |
| ------------------- | ------------------------ | ------------------------------------------------------------------------- |
| Main Controller     | `main.py`                | Controls the complete scanning workflow                                   |
| Target Validator    | `target_validator.py`    | Validates the target URL and connection                                   |
| Scope Manager       | `scope_manager.py`       | Controls allowed hosts, ports, paths, and request limits                  |
| HTTP Request Engine | `http_engine.py`         | Sends and manages HTTP requests                                           |
| Session Manager     | `session_manager.py`     | Maintains cookies, authentication sessions, and headers                   |
| Web Crawler         | `crawler.py`             | Discovers pages, links, forms, and parameters                             |
| JavaScript Analyzer | `js_analyzer.py`         | Extracts endpoints and security-relevant information from JavaScript      |
| Technology Detector | `technology_detector.py` | Identifies server technologies, frameworks, CMSs, and versions            |
| Endpoint Analyzer   | `endpoint_analyzer.py`   | Organizes discovered endpoints and identifies interesting attack surfaces |

---

# 4. Vulnerability Detection Modules

The following modules provide the main vulnerability coverage.

## 4.1 Cross-Site Scripting Detector

**File:** `xss_detector.py`

Detects potential:

* Reflected XSS
* Stored XSS
* DOM-based XSS indicators

Inputs:

* URL parameters
* Form fields
* Discovered JavaScript endpoints
* Reflected response content

The detector should initially focus on reflected XSS. Stored and DOM-based XSS can be added as advanced features.

---

## 4.2 SQL Injection Detector

**File:** `sqli_detector.py`

Detects potential SQL injection through controlled testing of:

* Query parameters
* Form parameters
* API parameters
* Numeric and string input fields

The detector compares baseline and test responses using:

* Response status
* Response length
* Response structure
* Error indicators
* Behavioral differences

A single changed response must not automatically be considered a confirmed vulnerability.

---

## 4.3 Cross-Site Request Forgery Detector

**File:** `csrf_detector.py`

Analyzes state-changing forms and checks for:

* Missing CSRF tokens
* Weak or predictable token patterns
* Missing SameSite cookie protection
* Missing Origin/Referer validation indicators

The crawler's existing CSRF candidate detection should feed this module.

---

## 4.4 Server-Side Request Forgery Detector

**File:** `ssrf_detector.py`

Detects potential SSRF risks in parameters that accept URLs or remote resources.

Examples of candidate parameters:

```text
url
uri
endpoint
callback
webhook
image_url
feed
proxy
destination
```

The module should use safe verification methods in an authorized laboratory environment.

---

## 4.5 Open Redirect Detector

**File:** `open_redirect_detector.py`

Tests parameters that may control redirects:

```text
next
url
redirect
return
return_url
destination
continue
```

It analyzes whether user-controlled input can redirect the application to an unintended external destination.

---

## 4.6 Path Traversal Detector

**File:** `path_traversal_detector.py`

Analyzes file and path-related parameters:

```text
file
filename
path
page
template
document
download
folder
```

It identifies potential unsafe file path handling without assuming that a candidate parameter is automatically vulnerable.

---

## 4.7 Local File Inclusion / Remote File Inclusion Detector

**File:** `file_inclusion_detector.py`

Detects potential file inclusion weaknesses in applications that load files based on user input.

Coverage includes:

* Local File Inclusion indicators
* Remote File Inclusion indicators
* Unsafe template loading
* Unsafe include/import parameters

This should be separated from path traversal because path traversal and file inclusion are related but different vulnerability classes.

---

## 4.8 Command Injection Detector

**File:** `command_injection_detector.py`

Analyzes parameters and endpoints that may pass user input into operating-system commands.

Candidate indicators include parameters related to:

```text
host
ping
ip
command
exec
cmd
process
```

Testing must be performed only against controlled lab applications.

---

## 4.9 Authentication Security Detector

**File:** `authentication_detector.py`

Detects authentication-related weaknesses such as:

* Missing authentication on sensitive endpoints
* Weak session cookie settings
* Session identifiers exposed in URLs
* Login pages without HTTPS
* Insecure logout/session invalidation indicators
* Missing rate-limiting indicators
* Default credential indicators where applicable

This module should not perform uncontrolled password guessing.

---

## 4.10 Authorization and Access Control Detector

**File:** `authorization_detector.py`

Analyzes potential broken access control issues, including:

* Publicly accessible administrative pages
* Sensitive endpoints accessible without authentication
* Inconsistent authorization responses
* Possible IDOR/BOLA patterns

Examples of candidate endpoints:

```text
/admin
/dashboard
/user
/account
/profile
/api/users/{id}
```

Confirmed authorization testing generally requires an authorized multi-user test environment.

---

## 4.11 Security Configuration Detector

**File:** `security_detector.py`

Analyzes:

### HTTP security headers

* Content-Security-Policy
* Strict-Transport-Security
* X-Frame-Options
* X-Content-Type-Options
* Referrer-Policy
* Permissions-Policy

### Cookie security

* Secure
* HttpOnly
* SameSite
* Domain
* Path

### Other configuration issues

* HTTP instead of HTTPS
* Directory listing
* Server banners
* Debug information
* Insecure redirects
* Weak TLS configuration indicators

---

## 4.12 TLS/SSL Security Detector

**File:** `tls_detector.py`

Checks:

* Certificate validity
* Certificate expiration
* Certificate hostname mismatch
* HTTP-to-HTTPS behavior
* TLS protocol support
* Weak cipher indicators where technically available
* Missing HSTS
* Insecure mixed-content indicators

This module should operate separately from general HTTP security-header checks.

---

## 4.13 Information Disclosure Detector

**File:** `information_disclosure_detector.py`

Analyzes:

* HTML comments
* Error messages
* Stack traces
* Debug output
* Server banners
* Framework banners
* Exposed configuration files
* Backup files
* Source map files
* Directory listings
* Sensitive paths revealed in robots.txt or sitemap.xml

Examples of sensitive file indicators:

```text
.env
.git/
backup.zip
config.php
database.sql
debug.log
```

---

## 4.14 Sensitive Data Exposure Detector

**File:** `sensitive_data_detector.py`

Searches responses for possible exposure of sensitive information, such as:

* API keys
* Access tokens
* Password-like values
* Private keys
* Email addresses
* Internal IP addresses
* Database connection strings
* Personally identifiable information indicators

This module should use carefully designed pattern matching and should avoid storing sensitive data unnecessarily.

---

## 4.15 Exposed Endpoint and Administrative Panel Detector

**File:** `exposed_endpoint_detector.py`

Analyzes discovered paths for:

* Admin panels
* Debug endpoints
* Development interfaces
* API documentation
* Health-check endpoints
* Monitoring endpoints
* Backup locations
* Management consoles

Examples:

```text
/admin
/administrator
/debug
/console
/swagger
/api-docs
/actuator
/health
/metrics
```

A discovered endpoint is not automatically a vulnerability. The detector must analyze access restrictions and information exposure.

---

## 4.16 Security Misconfiguration Detector

**File:** `misconfiguration_detector.py`

Detects configuration-related weaknesses, including:

* Directory listing
* Debug mode indicators
* Missing security headers
* Unnecessary HTTP methods
* Exposed development files
* Default application pages
* Insecure CORS indicators
* Weak cookie configuration
* Unnecessary server information disclosure

This module overlaps with the security detector but should handle broader application and server configuration checks.

---

## 4.17 CORS Misconfiguration Detector

**File:** `cors_detector.py`

Analyzes CORS-related headers and policies:

* `Access-Control-Allow-Origin`
* `Access-Control-Allow-Credentials`
* Origin reflection
* Wildcard origins
* Unsafe credentialed cross-origin configurations

This should be included as a separate module because CORS issues can expose sensitive authenticated data.

---

## 4.18 HTTP Method Security Detector

**File:** `http_method_detector.py`

Checks whether the application unnecessarily supports or exposes HTTP methods such as:

```text
OPTIONS
PUT
PATCH
DELETE
TRACE
```

The module should identify unexpected method support and unsafe configuration.

---

## 4.19 File Upload Security Detector

**File:** `file_upload_detector.py`

Analyzes discovered upload forms and endpoints for security controls such as:

* Missing file type restrictions
* Missing size restrictions
* Missing extension validation indicators
* Unsafe upload directory exposure
* Missing authentication
* Potential executable file handling

Testing should use harmless files in a controlled environment.

---

## 4.20 XML External Entity Detector

**File:** `xxe_detector.py`

Analyzes XML-processing endpoints for potential unsafe external entity handling.

Candidate endpoints include:

* XML APIs
* SOAP endpoints
* XML upload forms
* XML import functions

This is an advanced module and may require controlled test applications.

---

## 4.21 Server-Side Template Injection Detector

**File:** `ssti_detector.py`

Analyzes parameters used in template rendering.

Possible candidate technologies include:

* Jinja
* Twig
* Freemarker
* Velocity
* Handlebars-like template systems

The detector should first identify template-processing indicators before performing controlled verification.

---

## 4.22 Deserialization Risk Detector

**File:** `deserialization_detector.py`

Detects indicators of unsafe deserialization, including:

* Serialized object parameters
* Java serialization indicators
* PHP serialized data
* Unsafe object-like request structures
* Suspicious serialization cookies or parameters

This module should initially focus on passive detection and technology identification rather than active exploitation.

---

## 4.23 Prototype Pollution / Client-Side Object Injection Detector

**File:** `prototype_pollution_detector.py`

Analyzes JavaScript and JSON-based endpoints for indicators of unsafe object merging or prototype manipulation.

This is an advanced JavaScript-focused module.

---

## 4.24 GraphQL Security Detector

**File:** `graphql_detector.py`

Detects GraphQL endpoints and analyzes:

* Public introspection
* Excessive query exposure
* Missing authentication indicators
* Excessive query depth indicators
* Sensitive fields exposed through schema information

This module is optional for the MVP but useful for modern web applications.

---

## 4.25 WebSocket Security Detector

**File:** `websocket_detector.py`

Identifies WebSocket endpoints and analyzes:

* Missing authentication indicators
* Insecure WebSocket transport
* Origin validation indicators
* Exposed WebSocket endpoints

This should be considered an advanced feature.

---

# 5. Technology and Known Vulnerability Modules

## 5.1 Technology Fingerprinting

**File:** `technology_detector.py`

Identifies technologies using passive evidence such as:

* HTTP headers
* HTML metadata
* Script names
* CSS paths
* Framework-specific files
* CMS indicators
* Version strings

Possible technologies include:

```text
Apache
Nginx
IIS
PHP
Node.js
Python
Django
Flask
Laravel
WordPress
Joomla
Drupal
React
Angular
Vue
```

The detector should report confidence rather than claiming a technology with certainty.

---

## 5.2 CVE and Outdated Component Detector

**File:** `cve_detector.py`

Checks identified software and versions against a vulnerability database.

Recommended sources:

* NIST National Vulnerability Database
* CVE records
* Vendor security advisories
* Official CMS/plugin vulnerability databases where appropriate

The module should:

1. Identify a technology.
2. Identify its version if available.
3. Match the version against a vulnerability database.
4. Return possible CVEs.
5. Assign confidence.
6. Avoid reporting a CVE when the version is unknown.

This is important because VulnWatch includes outdated components and known CVE checks in its website scanning coverage.

---

## 5.3 WordPress Security Detector

**File:** `wordpress_detector.py`

Detects WordPress installations and analyzes:

* WordPress version exposure
* Plugin indicators
* Theme indicators
* Exposed XML-RPC
* Public user enumeration indicators
* Common administrative paths
* Known vulnerable plugin/version indicators

This module should only use passive and authorized checks.

---

# 6. Analysis and Verification Modules

## 6.1 Finding Normalizer

**File:** `finding_normalizer.py`

Converts findings from all detectors into one common format.

Example:

```python
{
    "title": "Missing Content-Security-Policy Header",
    "category": "Security Misconfiguration",
    "url": "https://example.com",
    "method": "GET",
    "parameter": None,
    "severity": "Medium",
    "confidence": "High",
    "evidence": "...",
    "recommendation": "Implement an appropriate CSP policy."
}
```

---

## 6.2 Vulnerability Verifier

**File:** `verifier.py`

Re-tests potential findings and assigns:

```text
Confirmed
Potential
Rejected
```

It should record:

* Test request
* Baseline response
* Verification response
* Evidence
* Confidence
* Reason for confirmation or rejection

This module is essential for reducing false positives.

---

## 6.3 Risk Assessment

**File:** `risk_manager.py`

Assigns:

```text
Critical
High
Medium
Low
Informational
```

Risk should consider:

* Impact
* Exploitability
* Authentication requirements
* Exposure
* Confidence
* Affected endpoint importance

For advanced scoring, use CVSS where sufficient information is available.

---

## 6.4 Finding Manager

**File:** `finding_manager.py`

Stores and organizes all findings.

Each finding should contain:

```text
Finding ID
Scan ID
Title
Category
URL
HTTP Method
Parameter
Severity
Confidence
Evidence
Description
Impact
Recommendation
References
Status
Timestamp
```

---

# 7. Supporting Modules

| Module                 | File                      | Purpose                                       |
| ---------------------- | ------------------------- | --------------------------------------------- |
| Database Manager       | `database_manager.py`     | Stores scans, URLs, parameters, and findings  |
| Authentication Manager | `session_manager.py`      | Handles authorized sessions and cookies       |
| Configuration Manager  | `config_manager.py`       | Stores scanner settings                       |
| Logging Manager        | `logger.py`               | Records scanner events and errors             |
| Rate Limiter           | `rate_limiter.py`         | Controls request frequency                    |
| Export Manager         | `export_manager.py`       | Exports JSON, CSV, and HTML data              |
| Report Generator       | `report_generator.py`     | Produces final reports                        |
| Notification Manager   | `notification_manager.py` | Optional scan-completion notifications        |
| Plugin Manager         | `plugin_manager.py`       | Allows additional detectors to be added later |

---

# 8. Recommended Project Structure

```text
WebVulnerabilityScanner/
│
├── main.py
├── requirements.txt
├── README.md
├── LICENSE
│
├── config/
│   ├── settings.py
│   └── payloads.py
│
├── core/
│   ├── target_validator.py
│   ├── scope_manager.py
│   ├── http_engine.py
│   ├── session_manager.py
│   ├── crawler.py
│   ├── js_analyzer.py
│   ├── technology_detector.py
│   └── endpoint_analyzer.py
│
├── detectors/
│   ├── xss_detector.py
│   ├── sqli_detector.py
│   ├── csrf_detector.py
│   ├── ssrf_detector.py
│   ├── open_redirect_detector.py
│   ├── path_traversal_detector.py
│   ├── file_inclusion_detector.py
│   ├── command_injection_detector.py
│   ├── authentication_detector.py
│   ├── authorization_detector.py
│   ├── security_detector.py
│   ├── tls_detector.py
│   ├── information_disclosure_detector.py
│   ├── sensitive_data_detector.py
│   ├── exposed_endpoint_detector.py
│   ├── misconfiguration_detector.py
│   ├── cors_detector.py
│   ├── http_method_detector.py
│   ├── file_upload_detector.py
│   ├── xxe_detector.py
│   ├── ssti_detector.py
│   ├── deserialization_detector.py
│   ├── prototype_pollution_detector.py
│   ├── graphql_detector.py
│   ├── websocket_detector.py
│   ├── wordpress_detector.py
│   └── cve_detector.py
│
├── analysis/
│   ├── finding_normalizer.py
│   ├── verifier.py
│   ├── risk_manager.py
│   └── finding_manager.py
│
├── database/
│   ├── database_manager.py
│   └── scanner.db
│
├── reports/
│
├── web/
│   ├── app.py
│   ├── templates/
│   │   ├── index.html
│   │   ├── scan.html
│   │   └── report.html
│   └── static/
│       ├── style.css
│       └── script.js
│
├── tests/
│   ├── test_crawler.py
│   ├── test_http_engine.py
│   ├── test_detectors.py
│   └── test_verifier.py
│
└── docs/
    ├── architecture.md
    ├── modules.md
    ├── testing.md
    └── methodology.md
```

---

# 9. Development Priority

Do not build all modules at once. Use three development levels.

## Level 1 — Minimum Viable Product

These modules are mandatory:

1. Main Controller
2. Target Validator
3. Scope Manager
4. HTTP Request Engine
5. Web Crawler
6. Technology Detector
7. XSS Detector
8. SQL Injection Detector
9. CSRF Detector
10. Open Redirect Detector
11. Path Traversal Detector
12. Security Configuration Detector
13. Information Disclosure Detector
14. Exposed Endpoint Detector
15. Vulnerability Verifier
16. Risk Assessment
17. Finding Manager
18. Report Generator

---

## Level 2 — Expanded Coverage

Add:

1. SSRF Detector
2. File Inclusion Detector
3. Command Injection Detector
4. Authentication Detector
5. Authorization Detector
6. CORS Detector
7. TLS Detector
8. Sensitive Data Detector
9. File Upload Detector
10. CVE Detector
11. WordPress Detector

---

## Level 3 — Advanced Features

Add only if sufficient development time remains:

1. JavaScript Browser Analyzer
2. DOM XSS Detection
3. GraphQL Detector
4. WebSocket Detector
5. SSTI Detector
6. XXE Detector
7. Deserialization Risk Detector
8. Prototype Pollution Detector
9. Automated Authentication Workflows
10. Advanced CVSS Scoring
11. Plugin-Based Detector Architecture
12. Distributed Scanning

---

# 10. Main Application Workflow

```text
1. User enters target URL.

2. Target Validator checks:
   - URL format
   - HTTP/HTTPS protocol
   - DNS resolution
   - Reachability

3. Scope Manager establishes:
   - Allowed hostnames
   - Allowed ports
   - Crawl depth
   - Maximum pages
   - Request limits

4. HTTP Request Engine initializes:
   - Session
   - Headers
   - Cookies
   - Timeout
   - Redirect handling

5. Web Crawler discovers:
   - URLs
   - Parameters
   - Forms
   - Cookies
   - Headers
   - JavaScript files
   - API endpoints
   - robots.txt paths
   - sitemap.xml paths

6. Discovery modules analyze:
   - Technologies
   - Frameworks
   - CMS
   - Software versions
   - Interesting endpoints

7. Vulnerability detectors analyze the CrawlResult.

8. Potential findings are normalized.

9. Verifier re-tests potential findings.

10. Risk Manager calculates severity.

11. Finding Manager stores results.

12. Report Generator creates:
    - Executive summary
    - Vulnerability summary
    - Detailed findings
    - Evidence
    - Recommendations
    - Limitations
    - Methodology

13. Dashboard displays the results.
```

---

# 11. Database Design

## Scans

```text
scan_id
target_url
start_time
end_time
status
pages_crawled
requests_sent
```

## URLs

```text
url_id
scan_id
url
method
status_code
content_type
```

## Parameters

```text
parameter_id
url_id
name
location
value
```

## Technologies

```text
technology_id
scan_id
name
version
confidence
source
```

## Findings

```text
finding_id
scan_id
title
category
url
method
parameter
severity
confidence
evidence
description
impact
recommendation
status
```

## CVEs

```text
cve_id
scan_id
technology
version
cve_number
cvss_score
confidence
```

---

# 12. Testing Environment

Use only authorized vulnerable applications.

Recommended lab targets:

* OWASP Juice Shop
* DVWA
* WebGoat
* Mutillidae II
* A custom Flask vulnerable application
* A custom WordPress laboratory installation

Create a testing matrix covering:

| Test Area                 | Expected Result                         |
| ------------------------- | --------------------------------------- |
| Valid URL                 | Target accepted                         |
| Invalid URL               | Validation failure                      |
| Unreachable target        | Clear error                             |
| Crawl links               | URLs discovered                         |
| Forms                     | Forms and fields recorded               |
| Parameters                | Parameter names and locations recorded  |
| Security headers          | Missing/weak headers detected           |
| Cookies                   | Cookie attributes analyzed              |
| XSS lab target            | Potential XSS identified and verified   |
| SQLi lab target           | Potential SQLi identified and verified  |
| CSRF lab target           | Missing protection candidate identified |
| Open redirect lab target  | Redirect behavior analyzed              |
| Path traversal lab target | Candidate identified and verified       |
| Authentication lab target | Access-control differences analyzed     |
| CVE lab target            | Known component vulnerability matched   |
| Report generation         | HTML report produced                    |
| False-positive test       | Invalid finding rejected                |

---

# 13. Important Design Limitations

The scanner should clearly state that:

* A crawler cannot discover every endpoint.
* JavaScript-heavy applications may require browser automation.
* Authentication testing requires authorized credentials or session data.
* Technology fingerprinting may be uncertain.
* CVE detection depends on reliable software-version identification.
* Passive detection cannot prove exploitability.
* Some vulnerabilities require business-logic understanding.
* No automated scanner can guarantee complete vulnerability detection.

---

# 14. Recommended Development Order

### Phase 1 — Foundation

1. Create project structure.
2. Implement configuration management.
3. Implement logging.
4. Implement Target Validator.
5. Implement Scope Manager.

### Phase 2 — Request and Discovery

6. Implement HTTP Request Engine.
7. Integrate the uploaded Web Crawler.
8. Add JavaScript endpoint extraction.
9. Add Technology Detector.
10. Add Endpoint Analyzer.

### Phase 3 — Initial Vulnerability Detection

11. Security Configuration Detector.
12. Information Disclosure Detector.
13. Exposed Endpoint Detector.
14. XSS Detector.
15. SQL Injection Detector.
16. CSRF Detector.

### Phase 4 — Expanded Detection

17. Open Redirect Detector.
18. Path Traversal Detector.
19. SSRF Detector.
20. File Inclusion Detector.
21. Authentication Detector.
22. Authorization Detector.
23. CORS Detector.
24. TLS Detector.

### Phase 5 — Component Intelligence

25. WordPress Detector.
26. CVE Detector.
27. Sensitive Data Detector.
28. File Upload Detector.

### Phase 6 — Analysis

29. Finding Normalizer.
30. Vulnerability Verifier.
31. Risk Assessment.
32. Finding Manager.
33. Database Manager.

### Phase 7 — Reporting and Interface

34. HTML Report Generator.
35. PDF Export.
36. Flask Backend.
37. Web Dashboard.
38. Scan history.
39. Finding filtering.

### Phase 8 — Testing and Evaluation

40. Test against authorized vulnerable applications.
41. Measure true positives.
42. Measure false positives.
43. Measure scan duration.
44. Document limitations.
45. Prepare the final university presentation.

---

# 15. Final Recommended MVP

For a realistic university project, the final working application should include:

```text
Web Vulnerability Scanner
│
├── Target Validation
├── Scope Management
├── HTTP Request Engine
├── Web Crawler
├── Technology Detection
├── XSS Detection
├── SQL Injection Detection
├── CSRF Detection
├── Open Redirect Detection
├── Path Traversal Detection
├── Security Configuration Detection
├── Information Disclosure Detection
├── Exposed Endpoint Detection
├── Vulnerability Verification
├── Risk Assessment
├── Finding Management
├── SQLite Database
├── HTML Report Generator
└── Web Dashboard
```

This provides a manageable project scope while covering the main vulnerability categories publicly described by VulnWatch. Advanced modules such as SSRF, CVE matching, WordPress analysis, authentication testing, file inclusion, command injection, and browser-based JavaScript analysis can be added incrementally.
