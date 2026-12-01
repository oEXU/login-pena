# Security review checklist

Status reflects code in this repository, not a production certification. `Partial` means code exists but evidence, deployment configuration, or tests remain incomplete. Automated reports must be reviewed before release.

## OWASP ASVS Level 2 review

| Area | Status | Evidence / remaining work |
| --- | --- | --- |
| V1 Architecture, threat modeling | Partial | STRIDE summary is documented; independent threat-model review remains |
| V2 Authentication | Partial | TOTP enrollment, replay prevention, recovery, challenge attempt limit and distributed rate limits are tested; timing equivalence is not proven |
| V3 Session management | Partial | RS256 access JWT and hashed rotating refresh tokens; expiry, tampering, reuse and revocation paths are tested |
| V4 Access control | Partial | Admin role restriction and protected unauthenticated route are tested; negative tests for every role/path remain |
| V5 Validation, sanitization | Partial | Bean Validation and parameterized JPA; SQLi/XSS payloads are rejected before authentication lookup |
| V6 Stored cryptography | Partial | AES-256-GCM TOTP secrets, HMAC token hashes, RS256; key rotation procedure and review remain |
| V7 Error handling and logging | Partial | RFC 7807 handler and data-minimized audit events; production log/alert pipeline remains |
| V8 Data protection | Partial | No password or raw refresh/invite/recovery token columns; retention and backup encryption remain |
| V9 Communications | Partial | Secure cookies, HSTS and prod HTTPS redirect; TLS 1.2+ edge scan is not run here |
| V10 Malicious code | Partial | SpotBugs/Find Security Bugs, Semgrep and Gitleaks reports are attached; CodeQL awaits CI and SCA did not finish |
| V11 Business logic | Partial | Single-use invite and recovery flows; workflow abuse review remains |
| V12 Files and resources | N/A | No file upload endpoints |
| V13 API and web services | Partial | CORS allowlist, CSRF, schema validation and rate limits are tested; ZAP covered the public CSRF endpoint only |
| V14 Configuration | Partial | Secret env vars, disabled production docs/Actuator; production deployment review remains |

## OWASP Top 10 (2021)

| Category | Status | Notes |
| --- | --- | --- |
| A01 Broken Access Control | Partial | Admin endpoints use `ROLE_ADMIN`; test cross-user and recovery authorization paths |
| A02 Cryptographic Failures | Partial | AES-GCM, HMAC and RS256 are used; key lifecycle/rotation and TLS endpoint verification remain |
| A03 Injection | Partial | JPA repositories are parameterized; SQLi/XSS payload validation tests and SAST reports passed |
| A04 Insecure Design | Partial | Threat model and generic identify response exist; TOTP-only phishing risk is accepted residual risk |
| A05 Security Misconfiguration | Partial | Security headers, CORS allowlist and prod profile; reverse proxy must be reviewed |
| A06 Vulnerable and Outdated Components | Not verified | Dependency-Check started but NVD returned HTTP 524 during data update, so no dependency result is available |
| A07 Identification and Authentication Failures | Partial | TOTP replay prevention, lockouts and refresh rotation exist; full adversarial test suite remains |
| A08 Software and Data Integrity Failures | Partial | Versions are declared and CI scans are configured; artifact signing/SBOM/provenance remain |
| A09 Security Logging and Monitoring Failures | Partial | Audit table exists; external alerting, retention and access control remain |
| A10 Server-Side Request Forgery | N/A | No user-controlled outbound URL feature is implemented |

## Current evidence

- Java tests: 55 passed, 0 failed, 0 skipped. Testcontainers exercised PostgreSQL 17.8 and Valkey 9.2.
- JaCoCo: 85.8% line coverage and 65.4% branch coverage for `service`, `config` and `web`; bundle line coverage is 84.5%. Report: `backend/target/site/jacoco/index.html` and XML/CSV in `docs/security/evidence/`.
- SpotBugs + Find Security Bugs: no findings. Semgrep: 0 findings over 38 Java files. Gitleaks: no leaks in backend or security evidence.
- ZAP baseline/full: 0 fail-level alerts. One low alert reports that `XSRF-TOKEN` is readable by JavaScript; this is required by the SPA double-submit CSRF mechanism. Access and refresh cookies remain HttpOnly. Remaining ZAP alerts are informational. Reports: `docs/security/evidence/zap/`.
- OWASP Dependency-Check: analysis did not complete because the NVD endpoint returned HTTP 524 during data update; A06 remains unverified. The GitHub workflow reads optional `NVD_API_KEY` from repository secrets.
- CodeQL: configured in GitHub Actions; no local report was generated. TLS 1.2+ edge scan, authenticated DAST, and manual penetration test require a deployed HTTPS environment and remain pending.
