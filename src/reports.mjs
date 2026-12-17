import { randomUUID } from "node:crypto";

import {
  ACTION_NAME,
  ACTION_VERSION,
  CRAVIGIL_CHECKER_URL,
  CRAVIGIL_HOME_URL,
  CRAVIGIL_PRICING_URL,
} from "./constants.mjs";
import { escapeMarkdownCell, escapeMarkdownInline } from "./utils.mjs";

const VALID_URN_UUID_RE =
  /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const SIMPLE_SPDX_ID_RE = /^[A-Za-z0-9.-]+$/u;
const NON_SPDX_LICENSE_NAMES = new Set([
  "NOASSERTION",
  "NONE",
  "PROPRIETARY",
  "UNLICENSED",
]);
const SPDX_EXPRESSION_OP_RE = /\s(?:AND|OR|WITH)\s/u;

const formatCycloneDxLicenses = (rawLicenses) => {
  if (!Array.isArray(rawLicenses) || rawLicenses.length === 0) {
    return undefined;
  }

  if (rawLicenses.length === 1) {
    const [single] = rawLicenses;

    if (
      single &&
      !single.toUpperCase().startsWith("SEE LICENSE IN ") &&
      SPDX_EXPRESSION_OP_RE.test(single)
    ) {
      return [{ expression: single }];
    }
  }

  return rawLicenses.map((lic) => {
    const trimmed = lic.trim();

    if (
      SIMPLE_SPDX_ID_RE.test(trimmed) &&
      !NON_SPDX_LICENSE_NAMES.has(trimmed.toUpperCase())
    ) {
      return { license: { id: trimmed } };
    }

    return { license: { name: trimmed } };
  });
};

export const buildCycloneDx15Json = (
  parsed,
  { serialNumber, timestamp } = {}
) => {
  const existingSerial = parsed.metadata?.serialNumber;
  const resolvedSerial =
    serialNumber ??
    (existingSerial && VALID_URN_UUID_RE.test(existingSerial)
      ? existingSerial
      : `urn:uuid:${randomUUID()}`);

  const resolvedTimestamp =
    timestamp ?? parsed.metadata?.timestamp ?? new Date().toISOString();

  const rootComponent = parsed.metadata?.rootComponent ?? {
    bomRef: `root:${parsed.ecosystem}:application@0.0.0`,
    name: parsed.filename ?? `${parsed.ecosystem}-application`,
    type: "application",
    version: "0.0.0",
  };

  const components = parsed.components.map((component) => {
    const licenses = formatCycloneDxLicenses(component.licenses);

    return {
      "bom-ref": component.bomRef,
      ...(component.cpe ? { cpe: component.cpe } : {}),
      ...(component.hashes.length > 0 ? { hashes: component.hashes } : {}),
      ...(licenses ? { licenses } : {}),
      name: component.name,
      ...(component.purl ? { purl: component.purl } : {}),
      ...(component.supplier ? { supplier: { name: component.supplier } } : {}),
      type: "library",
      ...(component.version ? { version: component.version } : {}),
    };
  });

  const dependencyMap = new Map();

  for (const edge of parsed.dependencies) {
    const set = dependencyMap.get(edge.ref) ?? new Set();

    for (const target of edge.dependsOn) {
      set.add(target);
    }

    dependencyMap.set(edge.ref, set);
  }

  if (!dependencyMap.has(rootComponent.bomRef)) {
    const directTargets = parsed.components
      .filter((component) => component.dependencyScope === "direct")
      .map((component) => component.bomRef);
    const fallbackTargets =
      directTargets.length > 0
        ? directTargets
        : parsed.components.map((component) => component.bomRef);

    dependencyMap.set(rootComponent.bomRef, new Set(fallbackTargets));
  }

  const dependencies = [...dependencyMap.entries()].map(([ref, targets]) => ({
    dependsOn: [...targets],
    ref,
  }));

  return {
    bomFormat: "CycloneDX",
    components,
    dependencies,
    metadata: {
      ...(parsed.metadata?.authors?.length > 0
        ? { authors: parsed.metadata.authors.map((name) => ({ name })) }
        : {}),
      component: {
        "bom-ref": rootComponent.bomRef,
        name: rootComponent.name,
        ...(rootComponent.purl ? { purl: rootComponent.purl } : {}),
        type: rootComponent.type,
        version: rootComponent.version ?? "0.0.0",
      },
      ...(parsed.metadata?.supplier
        ? { supplier: { name: parsed.metadata.supplier } }
        : {}),
      timestamp: resolvedTimestamp,
      tools: {
        components: [
          {
            name: ACTION_NAME,
            type: "application",
            version: ACTION_VERSION,
          },
        ],
      },
    },
    serialNumber: resolvedSerial,
    specVersion: "1.5",
    version: parsed.metadata?.version ?? 1,
  };
};

const sarifLevelForFinding = (finding) => {
  if (
    finding.isKev ||
    finding.isEuvdExploited ||
    finding.severity === "CRITICAL" ||
    finding.severity === "HIGH"
  ) {
    return "error";
  }

  if (finding.severity === "MEDIUM") {
    return "warning";
  }

  return "note";
};

const sarifSecuritySeverity = (finding) => {
  if (
    typeof finding.cvssScore === "number" &&
    Number.isFinite(finding.cvssScore)
  ) {
    return finding.cvssScore.toFixed(1);
  }

  if (
    finding.isKev ||
    finding.isEuvdExploited ||
    finding.severity === "CRITICAL"
  ) {
    return "9.5";
  }

  if (finding.severity === "HIGH") {
    return "7.5";
  }

  if (finding.severity === "MEDIUM") {
    return "5.0";
  }

  return "2.5";
};

const sanitizeSarifUri = (rawUri) => {
  const posix = String(rawUri || "sbom.json")
    .replaceAll("\\", "/")
    .replace(/^\/+/u, "");

  return posix.length > 0 && !posix.startsWith("..") ? posix : "sbom.json";
};

export const buildSarifReport = ({ enrichment, parsed, score }) => {
  const rulesById = new Map();
  const results = [];
  const defaultArtifactUri = sanitizeSarifUri(
    parsed.scannedFiles?.[0] ?? parsed.filename ?? "sbom.json"
  );

  for (const finding of enrichment.findings) {
    const ruleId = finding.cveIds[0] ?? finding.id;
    const level = sarifLevelForFinding(finding);

    if (!rulesById.has(ruleId)) {
      const tags = ["security", "eu-cra", "sbom"];

      if (finding.isKev) {
        tags.push("cisa-kev", "actively-exploited", "article-14");
      }

      if (finding.isEuvdExploited) {
        tags.push("enisa-euvd", "actively-exploited", "article-14");
      }

      rulesById.set(ruleId, {
        defaultConfiguration: { level },
        fullDescription: {
          text: `${finding.summary}${
            finding.isKev
              ? " Listed in CISA Known Exploited Vulnerabilities (KEV) catalog — EU CRA Article 14 24-hour early warning may apply."
              : ""
          }${
            finding.isEuvdExploited
              ? ` Listed as actively exploited in ENISA EUVD (${finding.euvd?.euvdId ?? "EUVD"}).`
              : ""
          }`,
        },
        helpUri: finding.referenceUrl,
        id: ruleId,
        name: ruleId.replaceAll(/[^A-Za-z0-9]/gu, ""),
        properties: {
          "security-severity": sarifSecuritySeverity(finding),
          tags,
        },
        shortDescription: {
          text: `${finding.severity} vulnerability ${ruleId} in ${finding.componentName}`,
        },
      });
    }

    const artifactUri = sanitizeSarifUri(
      finding.componentSourceFiles?.[0] ?? defaultArtifactUri
    );
    const fixedText =
      finding.fixedVersions.length > 0
        ? ` Fixed in: ${finding.fixedVersions.join(", ")}.`
        : "";
    const exploitedFlags = [];

    if (finding.isKev) {
      exploitedFlags.push("CISA KEV");
    }

    if (finding.isEuvdExploited) {
      exploitedFlags.push(
        `ENISA EUVD (${finding.euvd?.euvdId ?? "exploited"})`
      );
    }

    const exploitedPrefix =
      exploitedFlags.length > 0
        ? `[ACTIVELY EXPLOITED: ${exploitedFlags.join(" + ")}] `
        : "";

    results.push({
      level,
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: 1 },
          },
        },
      ],
      message: {
        text: `${exploitedPrefix}${finding.componentName}@${finding.componentVersion} is affected by ${finding.id} (${ruleId}, severity ${finding.severity}). ${finding.summary}${fixedText}`,
      },
      partialFingerprints: {
        primaryLocationLineHash: `${artifactUri}:${finding.componentBomRef}:${finding.id}`,
      },
      ruleId,
    });
  }

  for (const check of score.checks) {
    if (check.status !== "fail" || check.id === "vulnerability-readiness") {
      continue;
    }

    const ruleId = `BSI-TR-03183-2/${check.id}`;

    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        defaultConfiguration: { level: "warning" },
        fullDescription: {
          text: `${check.summary} Remediation: ${check.remediation}`,
        },
        helpUri: CRAVIGIL_CHECKER_URL,
        id: ruleId,
        name: `BsiCheck_${check.id.replaceAll("-", "_")}`,
        properties: {
          tags: ["compliance", "eu-cra", "bsi-tr-03183-2", "sbom"],
        },
        shortDescription: {
          text: `${check.title} (${check.requirementRef})`,
        },
      });
    }

    results.push({
      level: "warning",
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: defaultArtifactUri },
            region: { startLine: 1 },
          },
        },
      ],
      message: {
        text: `${check.title} failed (${check.score}/${check.maxScore}): ${check.summary} ${check.remediation}`,
      },
      partialFingerprints: {
        primaryLocationLineHash: `${defaultArtifactUri}:${ruleId}`,
      },
      ruleId,
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        results,
        tool: {
          driver: {
            informationUri: CRAVIGIL_HOME_URL,
            name: ACTION_NAME,
            rules: [...rulesById.values()],
            version: ACTION_VERSION,
          },
        },
      },
    ],
    version: "2.1.0",
  };
};

export const buildStepSummaryMarkdown = ({
  enrichment,
  filesScanned,
  hasApiKey,
  ingestResult,
  parsed,
  score,
}) => {
  const lines = [
    `# ${ACTION_NAME}`,
    "",
    "| Metric | Result |",
    "| --- | --- |",
    `| **BSI TR-03183-2 Grade** | **${escapeMarkdownCell(score.grade)}** (${score.score}/100) |`,
    `| **Components Scanned** | ${parsed.components.length}${parsed.truncated ? ` (capped from ${parsed.totalComponentCount})` : ""} |`,
    `| **CISA KEV Matches** | ${enrichment.kevMatchCount} |`,
    `| **ENISA EUVD Exploited Matches** | ${enrichment.euvdMatchCount} |`,
    `| **Total OSV Findings** | ${enrichment.findings.length} |`,
    `| **Files Scanned** | ${filesScanned.length > 0 ? filesScanned.map((f) => `\`${escapeMarkdownCell(f)}\``).join(", ") : "none"} |`,
    `| **Feed Status** | CISA KEV: \`${enrichment.kevFeedStatus}\` · ENISA EUVD: \`${enrichment.euvdFeedStatus}\` · OSV.dev: \`${enrichment.osvFeedStatus}\` |`,
    "",
  ];

  if (enrichment.feedWarnings.length > 0) {
    lines.push("> [!WARNING]");
    lines.push(
      "> **Upstream Vulnerability Feed Degradation Detected — Verification Incomplete**"
    );

    for (const warning of enrichment.feedWarnings) {
      lines.push(`> - ${escapeMarkdownInline(warning)}`);
    }

    lines.push("");
  }

  if (score.article14AlertRequired) {
    lines.push("> [!CAUTION]");
    lines.push(
      "> **EU CRA Article 14(2)(a) — 24-Hour ENISA Early Warning Triage Required**"
    );
    lines.push(`> ${escapeMarkdownInline(score.article14Reason)}`);
    lines.push("");
  }

  lines.push("## BSI TR-03183-2 & EU CRA Readiness Checklist");
  lines.push("");
  lines.push("| Status | Check | Score | Coverage | Requirement | Summary |");
  lines.push("| --- | --- | --- | --- | --- | --- |");

  for (const check of score.checks) {
    lines.push(
      `| ${check.status.toUpperCase()} | ${escapeMarkdownCell(check.title)} | ${check.score}/${check.maxScore} | ${check.coveragePercent}% | ${escapeMarkdownCell(check.requirementRef)} | ${escapeMarkdownCell(check.summary)} |`
    );
  }

  lines.push("");

  const exploitedFindings = enrichment.findings.filter(
    (finding) => finding.isKev || finding.isEuvdExploited
  );

  if (exploitedFindings.length > 0) {
    lines.push("## Actively Exploited Vulnerabilities (CISA KEV / ENISA EUVD)");
    lines.push("");
    lines.push(
      "| Advisory / CVE | Feed | Component | Version | Fixed In | Action |"
    );
    lines.push("| --- | --- | --- | --- | --- | --- |");

    for (const finding of exploitedFindings.slice(0, 50)) {
      const idLabel = finding.kev?.cveId ?? finding.cveIds[0] ?? finding.id;
      const feedTags = [];

      if (finding.isKev) {
        feedTags.push("CISA KEV");
      }

      if (finding.isEuvdExploited) {
        feedTags.push(finding.euvd?.euvdId ?? "ENISA EUVD");
      }

      const fixed =
        finding.fixedVersions.length > 0
          ? finding.fixedVersions.join(", ")
          : "See advisory";
      const action =
        finding.kev?.requiredAction || "Patch or mitigate immediately";

      lines.push(
        `| ${escapeMarkdownCell(idLabel)} | ${escapeMarkdownCell(feedTags.join(", "))} | ${escapeMarkdownCell(finding.componentName)} | ${escapeMarkdownCell(finding.componentVersion)} | ${escapeMarkdownCell(fixed)} | ${escapeMarkdownCell(action)} |`
      );
    }

    lines.push("");
  }

  if (enrichment.findings.length > 0) {
    const displayed = enrichment.findings.slice(0, 50);

    lines.push("## Vulnerability Findings (OSV.dev)");
    lines.push("");
    lines.push(
      "| Advisory | CVEs | Severity | Exploited | Component | Fixed In | Summary |"
    );
    lines.push("| --- | --- | --- | --- | --- | --- | --- |");

    for (const finding of displayed) {
      const cves = finding.cveIds.length > 0 ? finding.cveIds.join(", ") : "-";
      const fixed =
        finding.fixedVersions.length > 0
          ? finding.fixedVersions.join(", ")
          : "-";
      const exploited =
        finding.isKev && finding.isEuvdExploited
          ? "KEV + EUVD"
          : finding.isKev
            ? "CISA KEV"
            : finding.isEuvdExploited
              ? "ENISA EUVD"
              : "No";

      lines.push(
        `| ${escapeMarkdownCell(finding.id)} | ${escapeMarkdownCell(cves)} | ${finding.severity} | ${exploited} | ${escapeMarkdownCell(`${finding.componentName}@${finding.componentVersion}`)} | ${escapeMarkdownCell(fixed)} | ${escapeMarkdownCell(finding.summary)} |`
      );
    }

    if (enrichment.findings.length > displayed.length) {
      lines.push("");
      lines.push(
        `_Showing first ${displayed.length} of ${enrichment.findings.length} findings._`
      );
    }

    lines.push("");
  }

  if (ingestResult?.attempted) {
    lines.push("## CRAVigil Post-Release Archive Sync");
    lines.push("");

    if (ingestResult.ok) {
      lines.push(
        `- **Status:** Synced release snapshot \`${escapeMarkdownCell(ingestResult.tagName)}\` for \`${escapeMarkdownCell(ingestResult.repoFullName)}\` (Release ID: \`${escapeMarkdownCell(ingestResult.releaseSbomId ?? "recorded")}\`).`
      );
    } else {
      lines.push(
        `- **Status:** Sync failed (${escapeMarkdownInline(ingestResult.error ?? "unknown error")}).`
      );
    }

    lines.push("");
  }

  const hasExploitedHits =
    enrichment.kevMatchCount > 0 || enrichment.euvdMatchCount > 0;
  const isLowBsiGrade = score.score < 80;
  const isApiKeyConfigured = Boolean(hasApiKey || ingestResult?.attempted);
  const showPostReleaseCoverageNotice =
    hasExploitedHits || isLowBsiGrade || !isApiKeyConfigured;

  lines.push("---");

  if (showPostReleaseCoverageNotice) {
    lines.push("### ⚠️ Post-Release EU CRA Article 14 Coverage Notice");
    lines.push(
      "> **CI actions stop running after you ship.** Under EU CRA Article 14 (active since **September 11, 2026**), manufacturers must file an ENISA early warning within **24 hours** when an actively exploited CVE hits *any previously shipped version still on the EU market*."
    );
    lines.push("");
    lines.push(
      "| What You Have Today (Free MIT Action) | Unlock with CRAVigil (Zero Self-Hosted Java/Postgres) |"
    );
    lines.push("| :--- | :--- |");
    lines.push(
      "| Build-time BSI TR-03183-2 + CISA KEV / ENISA EUVD check | **24/7 continuous 30-min watch** across every archived release tag |"
    );
    lines.push(
      "| Point-in-time PR pass/fail & SARIF export | **Immutable 24h Article 14 SLA clock** + Slack/Teams/Webhook alerts |"
    );
    lines.push(
      "| Manual transitive CVE triage | **Call-Graph AI VEX drafts** (`not_affected` citations) + **24h/72h ENISA SRP pre-filler** |"
    );
    lines.push("");
    lines.push(
      "- **Archive this release tag automatically:** add `cravigil-api-key: ${{ secrets.CRAVIGIL_API_KEY }}` and `release-tag: ${{ github.ref_name }}`"
    );
    lines.push(
      `- **Self-Serve Pricing (Auto EU VAT Invoice):** Free (1 private repo) · Starter **$49/mo** · **Founding Annual Pro [$299/yr](${CRAVIGIL_PRICING_URL})** *(save $1,249/yr vs. monthly Pro · 84% less than sbomify Business)*`
    );
  } else {
    lines.push(
      `_Release snapshot monitored by [CRAVigil](${CRAVIGIL_HOME_URL}) · BSI TR-03183-2 Grade **${escapeMarkdownCell(score.grade)}** (${score.score}/100) · 0 CISA KEV / ENISA EUVD hits._`
    );
  }

  return `${lines.join("\n")}\n`;
};

export const buildSummaryJson = ({
  enrichment,
  filesScanned,
  ingestResult,
  parsed,
  sarifPath,
  score,
}) =>
  JSON.stringify({
    article14AlertRequired: score.article14AlertRequired,
    bsiScore: score.score,
    checks: score.checks.map((check) => ({
      coveragePercent: check.coveragePercent,
      id: check.id,
      maxScore: check.maxScore,
      score: check.score,
      status: check.status,
    })),
    componentsCount: parsed.components.length,
    euvdCount: enrichment.euvdMatchCount,
    feeds: {
      euvd: enrichment.euvdFeedStatus,
      kev: enrichment.kevFeedStatus,
      osv: enrichment.osvFeedStatus,
    },
    feedWarnings: enrichment.feedWarnings,
    filesScanned,
    filesScannedCount: filesScanned.length,
    grade: score.grade,
    kevCount: enrichment.kevMatchCount,
    osvCount: enrichment.findings.length,
    sarifPath: sarifPath || "",
    severityCounts: score.severityCounts,
    sync: ingestResult?.attempted
      ? {
          ok: ingestResult.ok,
          releaseSbomId: ingestResult.releaseSbomId ?? null,
        }
      : { ok: null, skipped: true },
  });
