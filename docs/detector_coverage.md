# Detector coverage and verification settings

The **Test Website** button runs all 27 connected detector modules. The 24 modules
below supplement the existing security, reflected-XSS and SQL-injection modules.
This is a mixed active/passive assessment, not a guarantee that every vulnerability
has been tested or excluded. Every finding includes evidence, severity, confidence,
recommendation and a potential-finding status.

## Implemented checks

| Module | Default behavior | Verification requirements and limitations |
|---|---|---|
| `csrf_detector.py` | State-changing forms, visible CSRF token presence and weak-looking token values | Does not submit cross-origin forms or prove token validation. Origin and session binding need lab workflow tests. |
| `open_redirect_detector.py` | Replaces redirect GET parameters with a unique external canary; inspects Location without following it | Does not execute JavaScript redirects or POST-only flows. |
| `path_traversal_detector.py` | GET file/path candidates and nonexistent-path error comparisons | Actual file access needs a known non-sensitive lab canary. No OS or credential files are requested. |
| `file_inclusion_detector.py` | Include/template candidates and inclusion-specific error comparisons | Optional lab canary verifies returned inclusion content; remote code execution is not attempted. |
| `ssrf_detector.py` | URL-valued parameter candidates | Controlled callback correlation is required to verify server-side requests. No internal addresses or cloud metadata targets are generated. |
| `command_injection_detector.py` | Two independent non-destructive concatenated POSIX printf markers in GET candidates | Does not read files, persist changes, run callbacks, test Windows command syntaxes, or submit POST-only command forms. |
| `authentication_detector.py` | Login transport and session-like identifiers in URLs | Explicit protected-content markers enable anonymous access checks. No password guessing, lockout stress testing, or automatic logout workflow. |
| `authorization_detector.py` | Admin/account/object candidates | Explicit allowed and denied identities plus a protected-content marker enable IDOR/BOLA comparisons. HTTP 200 alone is insufficient. |
| `cors_detector.py` | Baseline CORS headers and a foreign Origin comparison | Credentialed reflection is a policy issue; data impact needs an authenticated browser. Wildcard plus credentials is labeled invalid configuration, not a browser credential leak. |
| `http_method_detector.py` | OPTIONS advertisements and harmless TRACE echo checks | Does not exercise PUT/PATCH/DELETE writes; advertised methods alone do not generate vulnerability findings. |
| `information_disclosure_detector.py` | Baseline error signatures, comments, recognizable config/Git/log/SQL artifacts, and discovered source maps | Successful status codes or generic soft-404 bodies do not prove exposed files. Sensitive evidence is hashed rather than copied. |
| `sensitive_data_detector.py` | Private-key, token, credential-assignment, database URL and internal-address patterns | Secret values are redacted; pattern matches do not validate live credentials. Public email addresses are not automatically vulnerabilities. |
| `exposed_endpoint_detector.py` | Discovered and common admin/debug/monitoring/documentation endpoints | Recognizable metrics or actuator environment bodies generate findings; public login/API docs are only candidates. |
| `misconfiguration_detector.py` | Development debugger/profiler signatures and JSON MIME-sniffing protection | This complements, rather than replaces, the existing header/cookie security detector. |
| `tls_detector.py` | Validated TLS handshake, expiration, negotiated protocol/cipher and HTTP resource references in HTTPS pages | Does not enumerate every supported cipher/protocol. Handshakes use the scanner's timeout. |
| `file_upload_detector.py` | File-input forms and upload transport | Explicit lab cases are required for harmless upload policy checks; HTML accept attributes cannot prove server-side validation. No executable file content is used. |
| `wordpress_detector.py` | CMS evidence, plugin/theme URL hints, debug log and public author metadata checks | Plugin `ver` parameters are hints, not assured versions. Public WordPress APIs/login/XML-RPC are not automatically flaws. |
| `cve_detector.py` | Source-attributed local advisory version matching | Starter feed is deliberately small: one verified jQuery advisory. Extend the feed for other products. Backports and fingerprint uncertainty prevent exploitability claims. |
| `xxe_detector.py` | XML endpoints and parser/entity error indicators | Configured XML templates and a controlled callback verifier enable external-entity correlation without file reads. |
| `ssti_detector.py` | Two randomized arithmetic checks for each of three template expression syntaxes, on GET parameters | Does not access template internals, files or commands. Reflected input alone does not count as evaluation. |
| `deserialization_detector.py` | PHP-object, Java-stream and pickle-like signatures in GET parameters and cookies | Never deserializes input or constructs executable gadget chains. Indicator-only assessment. |
| `prototype_pollution_detector.py` | Parsing/URL input and deep-merge co-occurrence in inline/external JavaScript | No runtime data flow or prototype mutation; findings are low-confidence indicators. |
| `graphql_detector.py` | Minimal __typename discovery and schema introspection | Introspection is informational. No depth/complexity stress tests or generated mutations. Explicit protected read queries can be configured. |
| `websocket_detector.py` | ws/wss references and transport indicators | Configured trusted-origin sockets can receive a foreign-Origin handshake check; no socket messages are sent. |

## Result coverage states

- `completed`: the implemented checks ran; this does not mean the website is safe.
- `indicator_only`: evidence/candidates collected, exploitability not verified.
- `requires_configuration`: test identities, callbacks or component evidence are missing.
- `not_applicable`: the relevant surface was not found in the observed inputs.
- `limited_database`: CVE assessment only covered products/advisories in the local feed.
- `partial`: one or more requests/checks failed; see the error details.

Default request, crawl-page, depth and finding-count caps remain removed. The
finite signatures and payload families describe detector coverage, not total
scan limits. Scope enforcement, connection timeouts and redirect-loop prevention
remain active. TLS probes and identity comparisons are isolated from scan cookies.

## Optional lab verification through the Python API

`run_scan(..., detector_options=options)` accepts these settings. No credentials or
configuration values are written to the combined results. Test cases must point
to explicitly authorized, in-scope resources. GET-only parameter probes and some
passive checks cannot replace end-to-end authenticated workflow testing.

```python
options = {
    "traversal_canary": {
        "payload": "../lab-canary.txt",
        "expected": "unique-non-sensitive-lab-content"
    },
    "inclusion_canary": {
        "payload": "lab-template",
        "expected": "unique-rendered-lab-content"
    },
    "authentication_cases": [{
        "url": "http://localhost:8000/private",
        "protected_marker": "unique-protected-content-marker"
    }],
    "authorization_cases": [{
        "url": "http://localhost:8000/api/accounts/123",
        "protected_marker": "unique-account-content-marker",
        "allowed_identity": {"cookies": {"session": "AUTHORIZED_OWNER_SESSION"}},
        "denied_identity": {"cookies": {"session": "AUTHORIZED_OTHER_USER_SESSION"}}
    }],
    "websocket_cases": [{
        "url": "ws://localhost:8000/socket",
        "requires_trusted_origin": True
    }]
}
```

SSRF uses `ssrf_callback_url` and `ssrf_callback_verifier(token)`. The verifier must
confirm that the controlled callback service observed that unique token from the
target; returning True without evidence invalidates the assessment.

XXE uses `xxe_callback_url`, `xxe_callback_verifier(token)` and `xxe_cases`, each
with `url`, optional `content_type`, and `body_template`. Example template:

```xml
<!DOCTYPE root [SCANNER_ENTITY_DECLARATION]><root>SCANNER_ENTITY_REFERENCE</root>
```

Uploads use `file_upload_cases` with `url`, `field`, `forbidden_extension`, optional
form `data`, and `acceptance_verifier(response, marker)`. Only harmless text content
and extensions txt/html/svg/bin are used. The verifier must confirm actual storage
of a file forbidden by the lab's documented policy, not merely HTTP 200 or reflected
input. Dispose of uploaded lab files after the test.

GraphQL cases use `graphql_cases` with `url`, a read-only `query`, and
`protected_marker`. Only configure queries whose returned content is known to be
protected in the current test identity.

## Advisory feed

Default feed: `data/advisories.json`. Replace it through `cve_advisory_file` or
extend the file with reviewed, source-attributed entries. Each entry needs `id`,
`products`, a packaging-compatible `affected` version range, `severity`,
`reference`, and `recommendation`. This matcher does not automatically synchronize
NVD, vendor advisories or commercial WordPress feeds. No match must never be
reported as proof that a product has no CVEs.

The included starter entry uses the affected range documented in the
[jQuery maintainer advisory](https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2).

## Local verification

Run `python -m unittest discover -s tests -v`. Tests simulate target responses and
cover positive evidence, false positives, callback/session configuration, secret
redaction, TLS, version boundaries and integration of all 27 detectors. Browser
tests validate result presentation separately. Real-world detection accuracy still
requires evaluation against authorized vulnerable applications and clean controls.
