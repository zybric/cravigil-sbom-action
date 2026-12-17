import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { buildIngestPayload, syncSnapshotToCravigil } from "../src/ingest.mjs";
import { parseCraInput } from "../src/parsers.mjs";
import { buildSarifReport, buildStepSummaryMarkdown } from "../src/reports.mjs";
import { scoreCraReadiness } from "../src/scorer.mjs";

const ACTION_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  ".."
);
const CJK_RE = /[\u4e00-\u9fff]/u;
const FORBIDDEN_VENDOR_RE = new RegExp(["cr", "eem"].join(""), "iu");

const REPO_CONTRACT_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const TAG_CONTRACT_RE = /^[A-Za-z0-9._/@+-]+$/u;
const SHA_CONTRACT_RE = /^[0-9a-f]{7,40}$/iu;
const MAX_INGEST_CONTRACT_CHARS = 1_950_000;

describe("SARIF 2.1.0, Markdown summary, and CRAVigil /api/cra/ingest contract", () => {
  it("produces a valid SARIF 2.1.0 report with rules, locations, and Article 14 tags", () => {
    const parsed = parseCraInput({
      content: JSON.stringify({
        lockfileVersion: 3,
        name: "demo",
        packages: {
          "": { dependencies: { axios: "^1.6.0" } },
          "node_modules/axios": { version: "1.6.0" },
        },
      }),
      filename: "services/web/package-lock.json",
    }).data;
    parsed.scannedFiles = ["services/web/package-lock.json"];

    const enrichment = {
      enrichmentTruncated: false,
      euvdFeedStatus: "live",
      euvdMatchCount: 1,
      feedWarnings: [],
      findings: [
        {
          aliases: ["CVE-2024-55555"],
          componentBomRef: "pkg:npm/axios@1.6.0",
          componentName: "axios",
          componentSourceFiles: ["services/web/package-lock.json"],
          componentVersion: "1.6.0",
          cveIds: ["CVE-2024-55555"],
          cvssScore: 9.8,
          euvd: { euvdId: "EUVD-2024-55555", exploited: true },
          fixedVersions: ["1.7.4"],
          id: "GHSA-aaaa-bbbb-cccc",
          isEuvdExploited: true,
          isKev: true,
          kev: {
            cveId: "CVE-2024-55555",
            dateAdded: "2024-06-01",
            dueDate: "2024-06-22",
            knownRansomwareCampaignUse: "Unknown",
            requiredAction: "Upgrade to 1.7.4",
          },
          referenceUrl: "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc",
          severity: "CRITICAL",
          summary: "Critical request smuggling",
        },
      ],
      kevFeedStatus: "live",
      kevMatchCount: 1,
      osvFeedStatus: "live",
      queriedComponentCount: 1,
      uniqueVulnerabilityCount: 1,
    };

    const score = scoreCraReadiness(parsed, enrichment);
    const sarif = buildSarifReport({ enrichment, parsed, score });

    assert.equal(sarif.version, "2.1.0");
    assert.equal(
      sarif.$schema,
      "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert.equal(sarif.runs.length, 1);
    assert.equal(
      sarif.runs[0].tool.driver.name,
      "CRAVigil EU CRA SBOM & KEV Check"
    );

    const vulnRule = sarif.runs[0].tool.driver.rules.find(
      (r) => r.id === "CVE-2024-55555"
    );
    assert.ok(vulnRule);
    assert.ok(vulnRule.properties.tags.includes("cisa-kev"));
    assert.ok(vulnRule.properties.tags.includes("enisa-euvd"));
    assert.equal(vulnRule.properties["security-severity"], "9.8");

    const vulnResult = sarif.runs[0].results.find(
      (r) => r.ruleId === "CVE-2024-55555"
    );
    assert.equal(vulnResult.level, "error");
    assert.equal(
      vulnResult.locations[0].physicalLocation.artifactLocation.uri,
      "services/web/package-lock.json"
    );

    const summary = buildStepSummaryMarkdown({
      enrichment,
      filesScanned: ["services/web/package-lock.json"],
      ingestResult: { attempted: false, ok: true },
      parsed,
      score,
    });
    assert.match(summary, /EU CRA Article 14\(2\)\(a\)/u);
    assert.match(summary, /CVE-2024-55555/u);
    assert.match(summary, /EUVD-2024-55555/u);
  });

  it("matches the exact CRAVigil POST /api/cra/ingest JSON contract for native and converted formats", async () => {
    const rawLock = JSON.stringify({
      lockfileVersion: 3,
      name: "demo-app",
      packages: {
        "": { dependencies: { lodash: "^4.17.21" }, name: "demo-app" },
        "node_modules/lodash": { version: "4.17.21" },
      },
    });
    const npmParsed = parseCraInput({
      content: rawLock,
      filename: "package-lock.json",
    }).data;

    // 1. Native single-file payload
    const nativePayload = buildIngestPayload({
      commitSha: "0123456789abcdef0123456789abcdef01234567",
      parsed: npmParsed,
      repoFullName: "acme-eu/platform",
      singleFile: { content: rawLock, filename: "package-lock.json" },
      tagName: "v2.4.1",
    });

    assert.match(nativePayload.repoFullName, REPO_CONTRACT_RE);
    assert.match(nativePayload.tagName, TAG_CONTRACT_RE);
    assert.match(nativePayload.commitSha, SHA_CONTRACT_RE);
    assert.equal(nativePayload.filename, "package-lock.json");
    assert.equal(nativePayload.content, rawLock);
    assert.ok(nativePayload.content.length <= MAX_INGEST_CONTRACT_CHARS);

    // 2. Non-native format (yarn.lock) converts cleanly to CycloneDX 1.5 JSON
    const yarnParsed = parseCraInput({
      content: `# yarn lockfile v1\n\nlodash@^4.17.21:\n  version "4.17.21"\n`,
      filename: "yarn.lock",
    }).data;

    const convertedPayload = buildIngestPayload({
      commitSha: "abcdef1",
      parsed: yarnParsed,
      repoFullName: "acme-eu/web",
      singleFile: { content: "ignored", filename: "yarn.lock" },
      tagName: "v1.0.0",
    });

    assert.equal(convertedPayload.filename, "cravigil-release.cdx.json");
    const cdxDoc = JSON.parse(convertedPayload.content);
    assert.equal(cdxDoc.bomFormat, "CycloneDX");
    assert.equal(cdxDoc.specVersion, "1.5");
    assert.equal(cdxDoc.components.length, 1);

    // 3. Full HTTP request verification (Authorization Bearer, redirect: error, JSON body)
    let capturedRequest = null;
    const fakeKey = ["crav", "contract", "test", "key123456"].join("_");

    const syncRes = await syncSnapshotToCravigil({
      apiKey: fakeKey,
      commitSha: "abcdef123456",
      dnsLookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
      fetchImpl: async (url, init) => {
        capturedRequest = { init, url };

        return new Response(
          JSON.stringify({
            ok: true,
            releaseCreated: true,
            releaseSbomId: "rel_001",
          }),
          { status: 201 }
        );
      },
      parsed: npmParsed,
      repoFullName: "acme-eu/platform",
      singleFile: { content: rawLock, filename: "package-lock.json" },
      tagName: "v2.4.1",
    });

    assert.equal(syncRes.ok, true);
    assert.equal(syncRes.releaseSbomId, "rel_001");
    assert.equal(
      capturedRequest.url,
      "https://cravigil.zybric.com/api/cra/ingest"
    );
    assert.equal(capturedRequest.init.method, "POST");
    assert.equal(capturedRequest.init.redirect, "error");
    assert.equal(
      capturedRequest.init.headers.Authorization,
      `Bearer ${fakeKey}`
    );
    const sentBody = JSON.parse(capturedRequest.init.body);
    assert.equal(sentBody.repoFullName, "acme-eu/platform");
    assert.equal(sentBody.tagName, "v2.4.1");
    assert.equal(sentBody.commitSha, "abcdef123456");
  });

  it("renders dynamic Post-Release EU CRA Article 14 Coverage Notice for KEV/EUVD hit, low BSI grade, or missing API key, and stays concise for clean synced builds", () => {
    const cleanCdx = parseCraInput({
      content: JSON.stringify({
        bomFormat: "CycloneDX",
        components: [
          {
            "bom-ref": "pkg:npm/zod@3.23.8",
            hashes: [{ alg: "SHA-256", content: "a".repeat(64) }],
            licenses: [{ license: { id: "MIT" } }],
            name: "zod",
            purl: "pkg:npm/zod@3.23.8",
            type: "library",
            version: "3.23.8",
          },
        ],
        dependencies: [
          { dependsOn: ["pkg:npm/zod@3.23.8"], ref: "root:app@1.0.0" },
        ],
        metadata: {
          component: {
            "bom-ref": "root:app@1.0.0",
            name: "clean-app",
            type: "application",
            version: "1.0.0",
          },
          supplier: { name: "Acme EU" },
          timestamp: "2026-12-17T08:00:00Z",
        },
        specVersion: "1.5",
        version: 1,
      }),
      filename: "bom.cdx.json",
    }).data;

    const cleanEnrichment = {
      enrichmentTruncated: false,
      euvdFeedStatus: "live",
      euvdMatchCount: 0,
      feedWarnings: [],
      findings: [],
      kevFeedStatus: "live",
      kevMatchCount: 0,
      osvFeedStatus: "live",
      queriedComponentCount: 1,
      uniqueVulnerabilityCount: 0,
    };

    const cleanScore = scoreCraReadiness(cleanCdx, cleanEnrichment);

    // 1. Clean scan WITHOUT cravigil-api-key -> shows Post-Release Coverage Notice
    const noKeySummary = buildStepSummaryMarkdown({
      enrichment: cleanEnrichment,
      filesScanned: ["bom.cdx.json"],
      hasApiKey: false,
      ingestResult: { attempted: false, ok: true },
      parsed: cleanCdx,
      score: cleanScore,
    });
    assert.match(
      noKeySummary,
      /Post-Release EU CRA Article 14 Coverage Notice/u
    );
    assert.match(noKeySummary, /https:\/\/cravigil\.zybric\.com\/pricing/u);
    assert.match(noKeySummary, /Auto EU VAT Invoice/u);
    assert.match(noKeySummary, /cravigil-api-key/u);
    assert.match(noKeySummary, /release-tag/u);
    assert.equal(FORBIDDEN_VENDOR_RE.test(noKeySummary), false);

    // 2. Clean scan (BSI >= 80) WITH cravigil-api-key -> concise footer, no noisy upsell table
    const syncedCleanSummary = buildStepSummaryMarkdown({
      enrichment: cleanEnrichment,
      filesScanned: ["bom.cdx.json"],
      hasApiKey: true,
      ingestResult: {
        attempted: true,
        ok: true,
        releaseSbomId: "rel_123",
        repoFullName: "acme/app",
        tagName: "v1.1.0",
      },
      parsed: cleanCdx,
      score: cleanScore,
    });
    assert.doesNotMatch(
      syncedCleanSummary,
      /Post-Release EU CRA Article 14 Coverage Notice/u
    );
    assert.match(syncedCleanSummary, /Release snapshot monitored by/u);

    // 3. Low BSI grade (< 80) WITH cravigil-api-key -> still shows Post-Release Coverage Notice
    const rawLock = parseCraInput({
      content: "requests==2.32.3\n",
      filename: "requirements.txt",
    }).data;
    const lowBsiScore = scoreCraReadiness(rawLock, cleanEnrichment);
    assert.ok(lowBsiScore.score < 80);

    const lowBsiSummary = buildStepSummaryMarkdown({
      enrichment: cleanEnrichment,
      filesScanned: ["requirements.txt"],
      hasApiKey: true,
      ingestResult: {
        attempted: true,
        ok: true,
        releaseSbomId: "rel_456",
        repoFullName: "acme/app",
        tagName: "v1.1.0",
      },
      parsed: rawLock,
      score: lowBsiScore,
    });
    assert.match(
      lowBsiSummary,
      /Post-Release EU CRA Article 14 Coverage Notice/u
    );

    // 4. KEV/EUVD hit WITH cravigil-api-key -> shows Post-Release Coverage Notice
    const kevEnrichment = {
      ...cleanEnrichment,
      kevMatchCount: 1,
      findings: [
        {
          aliases: ["CVE-2024-99999"],
          componentBomRef: "pkg:npm/zod@3.23.8",
          componentName: "zod",
          componentVersion: "3.23.8",
          cveIds: ["CVE-2024-99999"],
          cvssScore: 9.8,
          fixedVersions: ["3.24.0"],
          id: "GHSA-test-9999",
          isEuvdExploited: false,
          isKev: true,
          referenceUrl: "https://osv.dev/vulnerability/GHSA-test-9999",
          severity: "CRITICAL",
          summary: "Exploited vulnerability",
        },
      ],
    };
    const kevScore = scoreCraReadiness(cleanCdx, kevEnrichment);
    const kevSummary = buildStepSummaryMarkdown({
      enrichment: kevEnrichment,
      filesScanned: ["bom.cdx.json"],
      hasApiKey: true,
      ingestResult: {
        attempted: true,
        ok: true,
        releaseSbomId: "rel_789",
        repoFullName: "acme/app",
        tagName: "v1.1.0",
      },
      parsed: cleanCdx,
      score: kevScore,
    });
    assert.match(kevSummary, /Post-Release EU CRA Article 14 Coverage Notice/u);
    assert.equal(FORBIDDEN_VENDOR_RE.test(kevSummary), false);
  });

  it("maintains strict MIT public repository hygiene (zero forbidden payment-vendor or Chinese strings)", () => {
    const filesToScan = [];

    const walk = (dirPath) => {
      for (const entry of readdirSync(dirPath)) {
        if (entry === "node_modules" || entry === ".git") {
          continue;
        }

        const full = path.join(dirPath, entry);
        const rel = path.relative(ACTION_ROOT, full).split(path.sep).join("/");

        if (rel === "scripts/export-public.mjs") {
          continue;
        }

        const stat = statSync(full);

        if (stat.isDirectory()) {
          walk(full);
        } else {
          filesToScan.push(full);
        }
      }
    };

    walk(ACTION_ROOT);
    assert.ok(filesToScan.length > 0);

    for (const filePath of filesToScan) {
      const content = readFileSync(filePath, "utf-8");
      const rel = path.relative(ACTION_ROOT, filePath);

      assert.equal(
        FORBIDDEN_VENDOR_RE.test(content),
        false,
        `Forbidden payment-vendor reference found in ${rel}`
      );
      assert.equal(
        CJK_RE.test(content),
        false,
        `Chinese characters found in ${rel}`
      );
    }
  });
});
