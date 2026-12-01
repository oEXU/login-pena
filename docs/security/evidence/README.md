# Security evidence — 2026-12-01

These reports were produced from the local test stack. They are evidence for this run, not a production certification.

- `spotbugs.xml`: SpotBugs + Find Security Bugs; no findings.
- `semgrep-java.json`: Semgrep `p/java` and `p/security-audit`; 0 findings in 38 Java files.
- `gitleaks-backend.json`: Gitleaks result for the backend; no leaks. Gitleaks also passed over the security evidence, frontend source, docs, and workflow files.
- `zap/zap-baseline.html` and `.json`: baseline against `/api/auth/csrf`; 0 fail-level alerts, one low-risk alert for the readable CSRF cookie, and informational alerts.
- `zap/zap-full.html` and `.json`: full scan against `/api/auth/csrf`; 0 fail-level alerts, the same low-risk CSRF-cookie alert, and informational alerts.
- `jacoco.xml` and `jacoco.csv`: JaCoCo results from 55 passing tests. Security packages (`service`, `config`, `web`) have 85.8% line and 65.4% branch coverage; the whole bundle has 84.5% line coverage. The interactive HTML report is `backend/target/site/jacoco/index.html`.
- [Dependency-Check status](dependency-check-status.md): scan incomplete because the NVD endpoint returned HTTP 524 during its data update.

The CSRF cookie is deliberately readable by JavaScript so the SPA can send it in `X-XSRF-TOKEN`. Session access and refresh cookies remain HttpOnly. The ZAP target was the public CSRF endpoint; authenticated DAST is still required.
