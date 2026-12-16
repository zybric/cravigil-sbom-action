import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { enrichVulnerabilities } from "../src/feeds.mjs";
import { parseCraInput } from "../src/parsers.mjs";
import {
  meetsMinGrade,
  normalizeMinGradeInput,
  scoreCraReadiness,
} from "../src/scorer.mjs";

const SAMPLE_SHA256 = "a".repeat(64);

const makeCleanCycloneDx = (specVersion = "1.5") =>
  parseCraInput({
    content: JSON.stringify({
      bomFormat: "CycloneDX",
      components: [
        {
          "bom-ref": "pkg:npm/axios@1.7.7",
          hashes: [{ alg: "SHA-256", content: SAMPLE_SHA256 }],
          licenses: [{ license: { id: "MIT" } }],
          name: "axios",
          purl: "pkg:npm/axios@1.7.7",
          type: "library",
          version: "1.7.7",
        },
      ],
      dependencies: [
        { dependsOn: ["pkg:npm/axios@1.7.7"], ref: "root:app@1.0.0" },
      ],
      metadata: {
        component: {
          "bom-ref": "root:app@1.0.0",
          name: "acme-app",
          type: "application",
          version: "1.0.0",
        },
        supplier: { name: "Acme GmbH" },
        timestamp: "2026-01-15T12:00:00Z",
      },
      specVersion,
      version: 1,
    }),
    filename: "sbom.cdx.json",
  }).data;

const makeMockFeeds = ({
  euvdPayload = [
    { aliases: "CVE-2024-88888", baseScore: 9.8, id: "EUVD-2024-88888" },
  ],
  euvdStatus = 200,
  kevPayload = {
    vulnerabilities: [
      {
        cveID: "CVE-2024-12345",
        dateAdded: "2024-05-01",
        dueDate: "2024-05-22",
        knownRansomwareCampaignUse: "Known",
        product: "axios",
        requiredAction: "Upgrade immediately",
        vendorProject: "axios",
        vulnerabilityName: "Critical SSRF",
      },
    ],
  },
  kevStatus = 200,
  osvBatchPayload = { results: [{}] },
  osvBatchStatus = 200,
  osvDetails = {},
} = {}) => {
  return async (url) => {
    const href = String(url);

    if (href.includes("known_exploited_vulnerabilities.json")) {
      return new Response(JSON.stringify(kevPayload), { status: kevStatus });
    }

    if (href.includes("exploitedvulnerabilities")) {
      return new Response(JSON.stringify(euvdPayload), { status: euvdStatus });
    }

    if (href.includes("/v1/querybatch")) {
      return new Response(JSON.stringify(osvBatchPayload), {
        status: osvBatchStatus,
      });
    }

    if (href.includes("/v1/vulns/")) {
      const id = decodeURIComponent(href.split("/v1/vulns/")[1]);
      const detail = osvDetails[id];

      if (!detail) {
        return new Response("Not Found", { status: 404 });
      }

      return new Response(JSON.stringify(detail), { status: 200 });
    }

    throw new Error(`Unexpected URL in mock fetch: ${href}`);
  };
};

describe("BSI TR-03183-2 scoring and vulnerability feed enrichment", () => {
  it("scores a complete CycloneDX 1.5 SBOM with zero vulnerabilities as Grade A (100/100)", async () => {
    const parsed = makeCleanCycloneDx("1.5");
    const enrichment = await enrichVulnerabilities(parsed.components, {
      fetchImpl: makeMockFeeds(),
    });
    const score = scoreCraReadiness(parsed, enrichment);

    assert.equal(score.score, 100);
    assert.equal(score.grade, "A");
    assert.equal(score.article14AlertRequired, false);
    assert.equal(enrichment.feedWarnings.length, 0);
  });

  it("scores a complete SPDX 2.3 JSON SBOM as Grade A (100/100)", async () => {
    const parsed = parseCraInput({
      content: JSON.stringify({
        SPDXID: "SPDXRef-DOCUMENT",
        creationInfo: {
          created: "2026-02-01T00:00:00Z",
          creators: ["Organization: Acme GmbH"],
        },
        documentDescribes: ["SPDXRef-App"],
        name: "acme-app",
        packages: [
          { SPDXID: "SPDXRef-App", name: "acme-app", versionInfo: "1.0.0" },
          {
            SPDXID: "SPDXRef-axios",
            checksums: [{ algorithm: "SHA256", checksumValue: SAMPLE_SHA256 }],
            externalRefs: [
              {
                referenceCategory: "PACKAGE-MANAGER",
                referenceLocator: "pkg:npm/axios@1.7.7",
                referenceType: "purl",
              },
            ],
            licenseConcluded: "MIT",
            name: "axios",
            versionInfo: "1.7.7",
          },
        ],
        relationships: [
          {
            relatedSpdxElement: "SPDXRef-axios",
            relationshipType: "DEPENDS_ON",
            spdxElementId: "SPDXRef-App",
          },
        ],
        spdxVersion: "SPDX-2.3",
      }),
      filename: "bom.spdx.json",
    }).data;

    const enrichment = await enrichVulnerabilities(parsed.components, {
      fetchImpl: makeMockFeeds(),
    });
    const score = scoreCraReadiness(parsed, enrichment);

    assert.equal(score.score, 100);
    assert.equal(score.grade, "A");
  });

  it("warns on CycloneDX 1.4 format check (10/15 instead of 15/15)", async () => {
    const parsed = makeCleanCycloneDx("1.4");
    const enrichment = await enrichVulnerabilities(parsed.components, {
      fetchImpl: makeMockFeeds(),
    });
    const score = scoreCraReadiness(parsed, enrichment);
    const formatCheck = score.checks.find((c) => c.id === "sbom-format");

    assert.equal(formatCheck.score, 10);
    assert.equal(formatCheck.status, "warn");
    assert.equal(score.score, 95);
  });

  it("correlates OSV + CISA KEV + ENISA EUVD matches and caps grade at D", async () => {
    const parsed = makeCleanCycloneDx("1.5");
    const enrichment = await enrichVulnerabilities(parsed.components, {
      fetchImpl: makeMockFeeds({
        osvBatchPayload: {
          results: [
            { vulns: [{ id: "GHSA-test-kev1" }, { id: "GHSA-test-euvd" }] },
          ],
        },
        osvDetails: {
          "GHSA-test-euvd": {
            affected: [
              {
                ranges: [{ events: [{ introduced: "0" }, { fixed: "1.8.0" }] }],
              },
            ],
            aliases: ["CVE-2024-88888"],
            id: "GHSA-test-euvd",
            severity: [
              {
                score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                type: "CVSS_V3",
              },
            ],
            summary: "Exploited vulnerability in EUVD",
          },
          "GHSA-test-kev1": {
            affected: [
              {
                ranges: [{ events: [{ introduced: "0" }, { fixed: "1.7.8" }] }],
              },
            ],
            aliases: ["CVE-2024-12345"],
            id: "GHSA-test-kev1",
            severity: [{ score: "9.8", type: "CVSS_V3" }],
            summary: "Actively exploited vulnerability in CISA KEV",
          },
        },
      }),
    });

    assert.equal(enrichment.kevMatchCount, 1);
    assert.equal(enrichment.euvdMatchCount, 1);
    assert.equal(enrichment.findings.length, 2);

    const score = scoreCraReadiness(parsed, enrichment);
    assert.equal(score.article14AlertRequired, true);
    assert.equal(score.enisaEarlyWarningHours, 24);
    assert.equal(score.grade, "D");
    assert.equal(score.score, 80);
  });

  it("flags degraded feeds honestly in feedWarnings and reduces vulnerability check score", async () => {
    const parsed = makeCleanCycloneDx("1.5");
    const enrichment = await enrichVulnerabilities(parsed.components, {
      fetchImpl: makeMockFeeds({
        euvdStatus: 502,
        kevStatus: 503,
        osvBatchStatus: 500,
      }),
    });

    assert.equal(enrichment.kevFeedStatus, "degraded");
    assert.equal(enrichment.euvdFeedStatus, "degraded");
    assert.equal(enrichment.osvFeedStatus, "degraded");
    assert.equal(enrichment.feedWarnings.length, 3);

    const score = scoreCraReadiness(parsed, enrichment);
    const vulnCheck = score.checks.find(
      (c) => c.id === "vulnerability-readiness"
    );
    assert.equal(vulnCheck.status, "warn");
    assert.equal(vulnCheck.score, 14);
    assert.match(score.article14Reason, /Incomplete active-exploitation/u);
  });

  it("validates and compares bsi-min-grade thresholds accurately", () => {
    assert.equal(normalizeMinGradeInput(""), "");
    assert.equal(normalizeMinGradeInput("b"), "B");
    assert.throws(() => normalizeMinGradeInput("Z"), /Invalid bsi-min-grade/u);

    assert.equal(meetsMinGrade("A", "B"), true);
    assert.equal(meetsMinGrade("B", "B"), true);
    assert.equal(meetsMinGrade("C", "B"), false);
    assert.equal(meetsMinGrade("F", ""), true);
  });
});
