# CRAVigil EU CRA SBOM & KEV Check

[![EU CRA Article 14](https://img.shields.io/badge/EU%20CRA-Article%2014%20Ready-2563EB?style=flat-square)](https://cravigil.zybric.com) [![BSI TR-03183-2](https://img.shields.io/badge/BSI-TR--03183--2%20v2.0-0F172A?style=flat-square)](https://zybric.com/tools/eu-cra-sbom-readiness-checker) [![License: MIT](https://img.shields.io/badge/License-MIT-16A34A?style=flat-square)](LICENSE) [![Node 20 Zero Dependencies](https://img.shields.io/badge/Runtime-Node%2020%20Zero--Deps-0D9488?style=flat-square)](action.yml)

Free, MIT-licensed, zero-runtime-dependency GitHub Action that checks your repository lockfiles and CycloneDX/SPDX SBOMs against **CISA KEV**, **ENISA EUVD**, **OSV.dev**, and **BSI TR-03183-2** for **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Article 14** readiness.

- **Zero runtime dependencies** — runs directly on Node 20 built-ins (`dist/index.mjs`), no third-party `node_modules` supply-chain surface.
- **Zero signup & zero telemetry by default** — queries only public vulnerability feeds (`api.osv.dev`, `cisa.gov`, `euvdservices.enisa.europa.eu`) unless you explicitly opt in with `cravigil-api-key`.
- **Actionable CI output** — writes a rich Markdown table to `$GITHUB_STEP_SUMMARY`, sets structured outputs, and optionally exports **SARIF 2.1.0** for GitHub Code Scanning.

---

## Quick Start

Add this step to any GitHub Actions workflow (`.github/workflows/cra-check.yml`):

```yaml
name: EU CRA SBOM & KEV Check

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  cra-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run CRAVigil EU CRA SBOM & KEV Check
        id: cra
        uses: zybric/cravigil-sbom-action@v1
        with:
          path: "."
          fail-on-kev: "true"
          bsi-min-grade: "C"
```

### Example: Export SARIF 2.1.0 to GitHub Code Scanning

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4

  - name: Check SBOM & Generate SARIF
    uses: zybric/cravigil-sbom-action@v1
    with:
      path: "./sbom.cdx.json"
      fail-on-kev: "true"
      sarif-file: "reports/cravigil.sarif"

  - name: Upload SARIF to GitHub Security Tab
    if: always()
    uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: "reports/cravigil.sarif"
```

### Example: Optional Release Archive Sync to CRAVigil (24/7 Post-Release Watch)

```yaml
on:
  release:
    types: [published]

jobs:
  archive-release-sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Check & Archive Release SBOM
        uses: zybric/cravigil-sbom-action@v1
        with:
          path: "./package-lock.json"
          fail-on-kev: "true"
          cravigil-api-key: ${{ secrets.CRAVIGIL_API_KEY }}
          release-tag: ${{ github.ref_name }}
```

---

## What This Open-Source Action Checks

### 1. Supported Lockfiles & SBOM Formats (9 Formats)

Auto-detected when `path` points to a directory (ignoring `.git`, `node_modules`, `dist`, `target`, `vendor`, `.next`, and build caches) or parsed directly when `path` points to a file:

| Ecosystem / Standard | Supported Files |
| --- | --- |
| **CycloneDX SBOM** | CycloneDX 1.4, 1.5, and 1.6 JSON (`*.cdx.json`, `*sbom*.json`, `*bom*.json`) |
| **SPDX SBOM** | SPDX 2.2 and 2.3 JSON (`*.spdx.json`, `*spdx*.json`) |
| **JavaScript / Node.js** | `package-lock.json` (v1/v2/v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6/v9), `yarn.lock` (Classic v1 & Berry v2–v4) |
| **Rust** | `Cargo.lock` |
| **Go** | `go.mod` |
| **Python** | `requirements.txt` (`*requirements*.txt`), `poetry.lock` |

### 2. BSI TR-03183-2 v2.0 & EU CRA Readiness Scoring (`0–100`, Grade `A`–`F`)

Evaluates your SBOM / lockfiles across 8 weighted compliance criteria (totaling 100 points):

1. **Machine-Readable SBOM Format (15 pts)** — CycloneDX 1.5+ or SPDX 2.3+ JSON (`BSI TR-03183-2 v2.0 §5.1`).
2. **SBOM Metadata Completeness (10 pts)** — Creation timestamp, creator/supplier identity, and root product component (`§5.2.1`).
3. **Component Unique Identifiers (15 pts)** — Package URL (`purl`) or `CPE` coverage (`§5.2.2`).
4. **Exact Version Pinning (10 pts)** — Immutable exact component versions (`§5.2.2`).
5. **Cryptographic Hash Integrity (15 pts)** — `SHA-256`, `SHA-384`, or `SHA-512` hashes (`§5.2.2`).
6. **Dependency Graph & Scope (10 pts)** — Direct vs. transitive relationship edges (`§5.2.3`).
7. **License Metadata Coverage (5 pts)** — SPDX license identifiers (`§5.3`).
8. **Active Exploitation & Vulnerability Readiness (20 pts)** — Live OSV.dev + CISA KEV + ENISA EUVD correlation (`EU CRA Article 14(1)–(3)`). Any actively exploited CISA KEV or ENISA EUVD match caps the overall grade at `D` and triggers a 24-hour ENISA early-warning alert notice.

### 3. Live Vulnerability & Active-Exploitation Feeds

- **OSV.dev Batch API** (`https://api.osv.dev/v1/querybatch` + `/v1/vulns/<id>`)
- **CISA Known Exploited Vulnerabilities (KEV)** (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`)
- **ENISA European Vulnerability Database (EUVD) Exploited Feed** (`https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities`)

If any upstream feed is unreachable or degraded, the Action explicitly flags the degradation via `::warning::`, `$GITHUB_STEP_SUMMARY`, and `summary-json` — it never silently pretends 0 KEVs were confirmed.

---

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `path` | No | `.` | File or directory inside the workspace to scan. Enforces strict workspace boundary checks and a 5 MB per-file size limit. |
| `fail-on-kev` | No | `true` | Fail the workflow if any actively exploited CISA KEV or ENISA EUVD match is found. |
| `bsi-min-grade` | No | `''` | Optional minimum BSI TR-03183-2 readiness grade (`A`, `B`, `C`, `D`, or `F`). Fail the workflow if the overall grade is lower. |
| `sarif-file` | No | `''` | Optional output path inside the workspace to write a SARIF 2.1.0 report for GitHub Code Scanning. |
| `cravigil-api-key` | No | `''` | Optional CRAVigil Workspace API Key to archive the parsed release snapshot for 24/7 post-release monitoring. Masked immediately via `::add-mask::` and never logged. |
| `cravigil-api-url` | No | `https://cravigil.zybric.com/api/cra/ingest` | Optional HTTPS ingest URL (used only when `cravigil-api-key` is set). Non-HTTPS, private, and loopback hosts are blocked. |
| `release-tag` | No | `''` | Optional release tag override when syncing to CRAVigil (defaults to `GITHUB_REF_NAME`). |
| `repository` | No | `''` | Optional `owner/repo` override when syncing to CRAVigil (defaults to `GITHUB_REPOSITORY`). |

## Outputs

| Output | Description |
| --- | --- |
| `grade` | Overall EU CRA & BSI TR-03183-2 readiness grade (`A`, `B`, `C`, `D`, or `F`). |
| `bsi-score` | Numeric readiness score (`0`–`100`). |
| `components-count` | Total number of parsed software components. |
| `kev-count` | Number of actively exploited CISA KEV matches. |
| `euvd-count` | Number of actively exploited ENISA EUVD matches. |
| `osv-count` | Total number of OSV.dev vulnerability findings. |
| `files-scanned` | Comma-separated list of workspace-relative lockfile and SBOM paths scanned. |
| `sarif-path` | Workspace-relative path to the generated SARIF 2.1.0 file (empty if `sarif-file` was not set). |
| `summary-json` | Compact JSON summary containing grade, score, counts, feed statuses, feed warnings, and check results. |

---

## Privacy & Zero Telemetry

- **No hidden phone-home:** When `cravigil-api-key` is empty (the default), this Action makes **zero network requests** to `zybric.com` or `cravigil.zybric.com`.
- **Public feeds only:** In default mode, only package coordinates (`purl` / ecosystem + name + version) are sent to `api.osv.dev` to look up public advisories, alongside read-only downloads of the public CISA KEV and ENISA EUVD JSON catalogs. Source code is never read or transmitted.
- **Secret & boundary hardening:** Path traversal and symlinks escaping `GITHUB_WORKSPACE` are rejected for both `path` and `sarif-file`. `cravigil-api-key` is masked immediately via `::add-mask::` and redacted from all logs and error messages. `cravigil-api-url` enforces HTTPS with DNS/IP SSRF validation and disables HTTP redirects.

---

## Beyond CI: Watch Already-Shipped Releases 24/7 with CRAVigil

A CI check can only catch vulnerabilities that are already known **at build time**. Under **EU CRA Article 14**, if a dependency you shipped six months ago in `v1.4.2` is added to CISA KEV or ENISA EUVD at 3:00 AM, your **24-hour ENISA early-warning clock** starts immediately — even if nobody opens a Pull Request.

- **Try the free browser checker (no signup):** [EU CRA SBOM Readiness Checker](https://zybric.com/tools/eu-cra-sbom-readiness-checker)
- **Monitor shipped releases 24/7:** [CRAVigil](https://cravigil.zybric.com) archives immutable release SBOM snapshots, continuously correlates every shipped version against CISA KEV + ENISA EUVD + OSV.dev, tracks 24h / 72h Article 14 SLA countdowns, and generates CycloneDX VEX and ENISA early-warning drafts.

---

## Development

No `npm install` is required — the Action uses only Node 20+ built-ins:

```bash
npm run build        # Deterministically build dist/index.mjs from src/
npm run build:check  # Verify dist/index.mjs matches src/ byte-for-byte
npm test             # Run unit, security, and integration tests
```

## License

MIT — see [LICENSE](LICENSE).
