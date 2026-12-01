# OWASP Dependency-Check status — 2026-12-01

The `security-scans` Maven profile was started locally. Dependency-Check failed while updating the NVD vulnerability data: the NVD API returned HTTP 524, after which Dependency-Check reported that no CVE documents were available. The analysis did not produce a valid dependency report, so this run cannot establish whether dependencies have known vulnerabilities.

The GitHub Actions `sca` job reads the optional `NVD_API_KEY` repository secret through the environment variable `NVD_API_KEY`. Re-run the SCA job after NVD access is available and review its HTML/JSON reports before deployment.
