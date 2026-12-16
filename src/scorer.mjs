import { GRADE_RANK, STRONG_HASH_ALGORITHMS } from "./constants.mjs";

const ENISA_EARLY_WARNING_HOURS = 24;

const toPercent = (covered, total) => {
  if (total <= 0) {
    return 0;
  }

  return Math.round((covered / total) * 100);
};

const parseMajorMinor = (specVersion) => {
  if (!specVersion) {
    return 0;
  }

  const parsed = Number.parseFloat(String(specVersion));

  return Number.isFinite(parsed) ? parsed : 0;
};

const evaluateSbomFormatCheck = (parsed) => {
  if (parsed.detectedFormat === "cyclonedx") {
    const versionNum = parseMajorMinor(parsed.metadata.specVersion);

    if (versionNum >= 1.5) {
      return {
        coveragePercent: 100,
        id: "sbom-format",
        maxScore: 15,
        remediation:
          "Maintain CycloneDX 1.5+ JSON generation in CI/CD for every software release.",
        requirementRef: "BSI TR-03183-2 v2.0 §5.1 / EU CRA Annex I Part II",
        score: 15,
        status: "pass",
        summary: `Machine-readable CycloneDX ${parsed.metadata.specVersion ?? "1.5"} JSON SBOM detected.`,
        title: "Machine-Readable SBOM Format",
      };
    }

    return {
      coveragePercent: 70,
      id: "sbom-format",
      maxScore: 15,
      remediation:
        "Upgrade SBOM generation from CycloneDX 1.4 to CycloneDX 1.5+ or SPDX 2.3+.",
      requirementRef: "BSI TR-03183-2 v2.0 §5.1 / EU CRA Annex I Part II",
      score: 10,
      status: "warn",
      summary: `CycloneDX ${parsed.metadata.specVersion ?? "1.4"} detected; BSI TR-03183-2 v2.0 requires CycloneDX 1.5+ or SPDX 2.3+.`,
      title: "Machine-Readable SBOM Format",
    };
  }

  if (parsed.detectedFormat === "spdx") {
    const versionNum = parseMajorMinor(parsed.metadata.specVersion);

    if (versionNum >= 2.3) {
      return {
        coveragePercent: 100,
        id: "sbom-format",
        maxScore: 15,
        remediation:
          "Maintain SPDX 2.3+ JSON generation in CI/CD for every software release.",
        requirementRef: "BSI TR-03183-2 v2.0 §5.1 / EU CRA Annex I Part II",
        score: 15,
        status: "pass",
        summary: `Machine-readable SPDX ${parsed.metadata.specVersion ?? "2.3"} JSON SBOM detected.`,
        title: "Machine-Readable SBOM Format",
      };
    }

    return {
      coveragePercent: 70,
      id: "sbom-format",
      maxScore: 15,
      remediation: "Upgrade SBOM generation to SPDX 2.3+ or CycloneDX 1.5+.",
      requirementRef: "BSI TR-03183-2 v2.0 §5.1 / EU CRA Annex I Part II",
      score: 10,
      status: "warn",
      summary: `SPDX ${parsed.metadata.specVersion ?? "2.2"} detected; BSI TR-03183-2 v2.0 requires SPDX 2.3+ or CycloneDX 1.5+.`,
      title: "Machine-Readable SBOM Format",
    };
  }

  if (parsed.detectedFormat === "mixed-sbom-and-lockfile") {
    return {
      coveragePercent: 70,
      id: "sbom-format",
      maxScore: 15,
      remediation:
        "Generate standardized CycloneDX 1.5+ or SPDX 2.3+ SBOMs for all modules instead of mixing raw lockfiles.",
      requirementRef: "BSI TR-03183-2 v2.0 §5.1 / EU CRA Annex I Part II",
      score: 10,
      status: "warn",
      summary:
        "Mixed standardized SBOM and raw lockfiles scanned; full BSI TR-03183-2 format compliance requires CycloneDX 1.5+ or SPDX 2.3+.",
      title: "Machine-Readable SBOM Format",
    };
  }

  return {
    coveragePercent: 0,
    id: "sbom-format",
    maxScore: 15,
    remediation:
      "Convert raw lockfiles into a standardized CycloneDX 1.5+ or SPDX 2.3+ JSON SBOM during builds.",
    requirementRef: "BSI TR-03183-2 v2.0 §5.1 / EU CRA Annex I Part II",
    score: 0,
    status: "fail",
    summary: `Raw lockfile (${parsed.detectedFormat}) scanned instead of a standardized CycloneDX 1.5+ or SPDX 2.3+ SBOM.`,
    title: "Machine-Readable SBOM Format",
  };
};

const evaluateMetadataCheck = (parsed) => {
  const { hasCreatorOrSupplier, hasRootComponent, hasTimestamp } =
    parsed.metadata;

  let score = 0;

  if (hasTimestamp) {
    score += 4;
  }

  if (hasCreatorOrSupplier) {
    score += 3;
  }

  if (hasRootComponent) {
    score += 3;
  }

  const missing = [];

  if (!hasTimestamp) {
    missing.push("creation timestamp");
  }

  if (!hasCreatorOrSupplier) {
    missing.push("SBOM creator/supplier");
  }

  if (!hasRootComponent) {
    missing.push("root product component");
  }

  let status = "fail";

  if (score === 10) {
    status = "pass";
  } else if (score > 0) {
    status = "warn";
  }

  return {
    coveragePercent: Math.round((score / 10) * 100),
    id: "sbom-metadata",
    maxScore: 10,
    remediation:
      missing.length === 0
        ? "Keep SBOM creation timestamp, manufacturer/supplier identity, and root component metadata synchronized on every release."
        : `Populate missing SBOM metadata fields: ${missing.join(", ")}.`,
    requirementRef: "BSI TR-03183-2 v2.0 §5.2.1",
    score,
    status,
    summary:
      missing.length === 0
        ? "SBOM metadata includes creation timestamp, creator/supplier, and root component."
        : `Missing required SBOM metadata fields: ${missing.join(", ")}.`,
    title: "SBOM Metadata Completeness",
  };
};

const evaluateUniqueIdentifiersCheck = (parsed) => {
  const total = parsed.components.length;
  const covered = parsed.components.filter((component) =>
    Boolean(component.purl || component.cpe)
  ).length;
  const coveragePercent = toPercent(covered, total);
  const score = total > 0 ? Math.round((covered / total) * 15) : 0;

  let status = "fail";

  if (coveragePercent >= 95) {
    status = "pass";
  } else if (coveragePercent >= 60) {
    status = "warn";
  }

  return {
    coveragePercent,
    id: "unique-identifiers",
    maxScore: 15,
    remediation:
      coveragePercent >= 95
        ? "Continue emitting Package URLs (purl) or CPE identifiers for all third-party components."
        : "Ensure every component includes a valid Package URL (purl) or CPE so automated OSV/CVE correlation works reliably.",
    requirementRef: "BSI TR-03183-2 v2.0 §5.2.2 (Unique Identifiers)",
    score,
    status,
    summary: `${covered}/${total} components (${coveragePercent}%) include a purl or CPE identifier.`,
    title: "Component Unique Identifiers (purl / CPE)",
  };
};

const evaluateVersionPinningCheck = (parsed) => {
  const total = parsed.components.length;
  const pinned = parsed.components.filter(
    (component) => component.isExactVersion && component.version.length > 0
  ).length;
  const coveragePercent = toPercent(pinned, total);
  const score = total > 0 ? Math.round((pinned / total) * 10) : 0;

  let status = "fail";

  if (coveragePercent === 100) {
    status = "pass";
  } else if (coveragePercent >= 80) {
    status = "warn";
  }

  return {
    coveragePercent,
    id: "version-pinning",
    maxScore: 10,
    remediation:
      coveragePercent === 100
        ? "All components resolve to exact immutable versions."
        : `Pin the remaining ${total - pinned} unpinned or floating dependency version(s) to exact releases.`,
    requirementRef: "BSI TR-03183-2 v2.0 §5.2.2 (Component Version)",
    score,
    status,
    summary: `${pinned}/${total} components (${coveragePercent}%) are pinned to exact versions.`,
    title: "Exact Version Pinning",
  };
};

const evaluateCryptoHashesCheck = (parsed) => {
  const total = parsed.components.length;
  const hashed = parsed.components.filter((component) =>
    component.hashes.some((hash) => STRONG_HASH_ALGORITHMS.has(hash.alg))
  ).length;
  const coveragePercent = toPercent(hashed, total);
  const score = total > 0 ? Math.round((hashed / total) * 15) : 0;

  let status = "fail";

  if (coveragePercent >= 90) {
    status = "pass";
  } else if (coveragePercent >= 50) {
    status = "warn";
  }

  return {
    coveragePercent,
    id: "cryptographic-hashes",
    maxScore: 15,
    remediation:
      coveragePercent >= 90
        ? "Strong cryptographic integrity hashes (SHA-256/SHA-512) are present across components."
        : "Include SHA-256 or SHA-512 integrity hashes for every component artifact.",
    requirementRef: "BSI TR-03183-2 v2.0 §5.2.2 (Hash Value)",
    score,
    status,
    summary: `${hashed}/${total} components (${coveragePercent}%) include SHA-256/SHA-384/SHA-512 integrity hashes.`,
    title: "Cryptographic Hash Integrity",
  };
};

const evaluateDependencyGraphCheck = (parsed) => {
  const hasEdges = parsed.dependencies.some(
    (edge) => edge.dependsOn.length > 0
  );
  const classifiedCount = parsed.components.filter(
    (component) => component.dependencyScope !== "unknown"
  ).length;
  const hasScopeClassification = classifiedCount > 0;
  const coveragePercent = toPercent(classifiedCount, parsed.components.length);

  if (hasEdges && hasScopeClassification) {
    return {
      coveragePercent: Math.max(coveragePercent, 100),
      id: "dependency-graph",
      maxScore: 10,
      remediation:
        "Maintain full direct-to-transitive dependency graph edges in every released SBOM.",
      requirementRef: "BSI TR-03183-2 v2.0 §5.2.3 / EU CRA Annex I Part II (1)",
      score: 10,
      status: "pass",
      summary: `Dependency graph recorded (${parsed.dependencies.length} relationship nodes with direct/transitive classification).`,
      title: "Dependency Graph & Direct/Transitive Scope",
    };
  }

  if (hasEdges || hasScopeClassification) {
    return {
      coveragePercent: Math.max(coveragePercent, 50),
      id: "dependency-graph",
      maxScore: 10,
      remediation:
        "Include both root-to-direct relationships and transitive dependency edges in the SBOM dependency graph.",
      requirementRef: "BSI TR-03183-2 v2.0 §5.2.3 / EU CRA Annex I Part II (1)",
      score: 5,
      status: "warn",
      summary:
        "Partial dependency relationship metadata detected; full transitive graph edges are incomplete.",
      title: "Dependency Graph & Direct/Transitive Scope",
    };
  }

  return {
    coveragePercent: 0,
    id: "dependency-graph",
    maxScore: 10,
    remediation:
      "Emit a dependency graph distinguishing top-level direct dependencies from transitive packages.",
    requirementRef: "BSI TR-03183-2 v2.0 §5.2.3 / EU CRA Annex I Part II (1)",
    score: 0,
    status: "fail",
    summary:
      "No dependency graph or direct-vs-transitive relationship data detected.",
    title: "Dependency Graph & Direct/Transitive Scope",
  };
};

const evaluateLicenseMetadataCheck = (parsed) => {
  const total = parsed.components.length;
  const licensed = parsed.components.filter(
    (component) => component.licenses.length > 0
  ).length;
  const coveragePercent = toPercent(licensed, total);
  const score = total > 0 ? Math.round((licensed / total) * 5) : 0;

  let status = "fail";

  if (coveragePercent >= 80) {
    status = "pass";
  } else if (coveragePercent >= 30) {
    status = "warn";
  }

  return {
    coveragePercent,
    id: "license-metadata",
    maxScore: 5,
    remediation:
      coveragePercent >= 80
        ? "License metadata coverage meets baseline SBOM hygiene."
        : "Attach SPDX license identifiers to components during SBOM generation for legal & due-diligence readiness.",
    requirementRef: "BSI TR-03183-2 v2.0 §5.3 (Recommended License Data)",
    score,
    status,
    summary: `${licensed}/${total} components (${coveragePercent}%) include license metadata.`,
    title: "License Metadata Coverage",
  };
};

const countSeverities = (enrichment) => {
  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    LOW: 0,
    MEDIUM: 0,
    UNKNOWN: 0,
  };

  for (const finding of enrichment.findings) {
    counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
  }

  return counts;
};

const collectIncompleteCoverageReasons = (parsed, enrichment) => {
  const reasons = [];

  if (enrichment.kevFeedStatus === "degraded") {
    reasons.push("CISA KEV feed degraded");
  }

  if (enrichment.euvdFeedStatus === "degraded") {
    reasons.push("ENISA EUVD feed degraded");
  }

  if (enrichment.osvFeedStatus === "degraded") {
    reasons.push("OSV.dev feed degraded");
  }

  if (enrichment.enrichmentTruncated) {
    reasons.push("OSV detail enrichment capped at 40 unique advisories");
  }

  if (parsed.truncated) {
    reasons.push(
      `component scan capped at ${parsed.components.length} of ${parsed.totalComponentCount} components`
    );
  }

  return reasons;
};

const evaluateVulnerabilityCheck = (
  enrichment,
  severityCounts,
  incompleteReasons
) => {
  const incompleteSuffix =
    incompleteReasons.length > 0
      ? ` Incomplete active-exploitation verification (${incompleteReasons.join("; ")}).`
      : "";

  const exploitedCount =
    enrichment.kevMatchCount + (enrichment.euvdMatchCount ?? 0);

  if (exploitedCount > 0) {
    return {
      coveragePercent: 0,
      id: "vulnerability-readiness",
      maxScore: 20,
      remediation:
        "EU CRA Article 14(2)(a) requires submitting an early warning to your designated CSIRT and ENISA within 24 hours of becoming aware of an actively exploited vulnerability, followed by a vulnerability notification within 72 hours. Patch or mitigate actively exploited components immediately.",
      requirementRef: "EU CRA Article 14(1)-(3) (24h ENISA Early Warning)",
      score: 0,
      status: "fail",
      summary: `${enrichment.kevMatchCount} CISA KEV and ${enrichment.euvdMatchCount ?? 0} ENISA EUVD actively exploited match(es) detected alongside ${enrichment.findings.length} total OSV finding(s). 24-hour ENISA early-warning triage required.${incompleteSuffix}`,
      title:
        "Active Exploitation & Vulnerability Readiness (OSV + CISA KEV + ENISA EUVD)",
    };
  }

  const criticalOrHigh = severityCounts.CRITICAL + severityCounts.HIGH;

  if (criticalOrHigh > 0) {
    const score = Math.max(
      0,
      10 - severityCounts.CRITICAL * 5 - severityCounts.HIGH * 2
    );

    return {
      coveragePercent: Math.round((score / 20) * 100),
      id: "vulnerability-readiness",
      maxScore: 20,
      remediation:
        incompleteReasons.length > 0
          ? "Remediate all Critical and High OSV vulnerabilities and re-verify against live CISA KEV, ENISA EUVD, and OSV.dev feeds once full coverage is restored."
          : "Remediate all Critical and High OSV vulnerabilities and verify whether active exploitation indicators emerge in CISA KEV or ENISA EUVD.",
      requirementRef:
        "EU CRA Article 14 & Annex I Part II (Vulnerability Handling)",
      score,
      status: "fail",
      summary: `${severityCounts.CRITICAL} Critical and ${severityCounts.HIGH} High OSV vulnerabilities detected (0 CISA KEV / ENISA EUVD matches confirmed).${incompleteSuffix}`,
      title:
        "Active Exploitation & Vulnerability Readiness (OSV + CISA KEV + ENISA EUVD)",
    };
  }

  if (enrichment.findings.length > 0) {
    const baseScore = Math.max(
      12,
      18 - severityCounts.MEDIUM * 2 - severityCounts.LOW
    );
    const score =
      incompleteReasons.length > 0 ? Math.min(baseScore, 14) : baseScore;

    return {
      coveragePercent: Math.round((score / 20) * 100),
      id: "vulnerability-readiness",
      maxScore: 20,
      remediation:
        incompleteReasons.length > 0
          ? "Schedule upgrades for Medium/Low vulnerabilities and re-run once full OSV.dev, CISA KEV, and ENISA EUVD coverage is available."
          : "Schedule upgrades for remaining Medium/Low vulnerabilities during regular maintenance windows.",
      requirementRef:
        "EU CRA Article 14 & Annex I Part II (Vulnerability Handling)",
      score,
      status: "warn",
      summary: `${enrichment.findings.length} Medium/Low OSV vulnerability finding(s) detected; 0 Critical/High.${incompleteSuffix}`,
      title:
        "Active Exploitation & Vulnerability Readiness (OSV + CISA KEV + ENISA EUVD)",
    };
  }

  if (incompleteReasons.length > 0) {
    return {
      coveragePercent: 70,
      id: "vulnerability-readiness",
      maxScore: 20,
      remediation:
        "Re-run the scan once upstream OSV.dev, CISA KEV, and ENISA EUVD feeds are reachable to confirm zero actively exploited vulnerabilities.",
      requirementRef: "EU CRA Article 14(1)-(3) (24h ENISA Early Warning)",
      score: 14,
      status: "warn",
      summary: `No vulnerabilities reported from partial scan, but active-exploitation verification is incomplete (${incompleteReasons.join("; ")}).`,
      title:
        "Active Exploitation & Vulnerability Readiness (OSV + CISA KEV + ENISA EUVD)",
    };
  }

  return {
    coveragePercent: 100,
    id: "vulnerability-readiness",
    maxScore: 20,
    remediation:
      "Continue continuous post-release monitoring against OSV.dev, CISA KEV, and ENISA EUVD so any newly exploited CVE triggers your 24h ENISA workflow.",
    requirementRef: "EU CRA Article 14(1)-(3) (24h ENISA Early Warning)",
    score: 20,
    status: "pass",
    summary: `0 OSV vulnerabilities, 0 CISA KEV, and 0 ENISA EUVD matches across ${enrichment.queriedComponentCount} queried component(s).`,
    title:
      "Active Exploitation & Vulnerability Readiness (OSV + CISA KEV + ENISA EUVD)",
  };
};

const gradeFromScore = (score, article14AlertRequired) => {
  let grade = "F";

  if (score >= 90) {
    grade = "A";
  } else if (score >= 80) {
    grade = "B";
  } else if (score >= 70) {
    grade = "C";
  } else if (score >= 55) {
    grade = "D";
  }

  if (
    article14AlertRequired &&
    (grade === "A" || grade === "B" || grade === "C")
  ) {
    return "D";
  }

  return grade;
};

export const normalizeMinGradeInput = (raw) => {
  const trimmed = String(raw ?? "")
    .trim()
    .toUpperCase();

  if (trimmed.length === 0) {
    return "";
  }

  if (!Object.hasOwn(GRADE_RANK, trimmed)) {
    throw new Error(
      `Invalid bsi-min-grade "${raw}". Expected one of: A, B, C, D, F.`
    );
  }

  return trimmed;
};

export const meetsMinGrade = (actualGrade, minGrade) => {
  if (!minGrade) {
    return true;
  }

  return (GRADE_RANK[actualGrade] ?? 0) >= (GRADE_RANK[minGrade] ?? 0);
};

export const scoreCraReadiness = (parsed, enrichment) => {
  const severityCounts = countSeverities(enrichment);
  const incompleteReasons = collectIncompleteCoverageReasons(
    parsed,
    enrichment
  );

  const checks = [
    evaluateSbomFormatCheck(parsed),
    evaluateMetadataCheck(parsed),
    evaluateUniqueIdentifiersCheck(parsed),
    evaluateVersionPinningCheck(parsed),
    evaluateCryptoHashesCheck(parsed),
    evaluateDependencyGraphCheck(parsed),
    evaluateLicenseMetadataCheck(parsed),
    evaluateVulnerabilityCheck(enrichment, severityCounts, incompleteReasons),
  ];

  const totalScore = Math.max(
    0,
    Math.min(
      100,
      checks.reduce((sum, check) => sum + check.score, 0)
    )
  );

  const euvdMatchCount = enrichment.euvdMatchCount ?? 0;
  const article14AlertRequired =
    enrichment.kevMatchCount > 0 || euvdMatchCount > 0;
  const grade = gradeFromScore(totalScore, article14AlertRequired);

  let article14Reason =
    "No CISA KEV or ENISA EUVD actively exploited vulnerabilities were matched in this scan. No immediate 24-hour ENISA Article 14 early warning is triggered.";

  if (article14AlertRequired) {
    article14Reason = `${enrichment.kevMatchCount} CISA KEV and ${euvdMatchCount} ENISA EUVD actively exploited vulnerability match(es) detected. EU CRA Article 14(2)(a) requires an early-warning notification to your designated CSIRT and ENISA within 24 hours of awareness.`;
  } else if (incompleteReasons.length > 0) {
    article14Reason = `Incomplete active-exploitation verification (${incompleteReasons.join("; ")}). Manual review or re-scan required before concluding no 24-hour ENISA Article 14 early warning applies.`;
  }

  return {
    article14AlertRequired,
    article14Reason,
    checks,
    enisaEarlyWarningHours: article14AlertRequired
      ? ENISA_EARLY_WARNING_HOURS
      : null,
    euvdMatchCount,
    grade,
    kevMatchCount: enrichment.kevMatchCount,
    score: totalScore,
    severityCounts,
  };
};
