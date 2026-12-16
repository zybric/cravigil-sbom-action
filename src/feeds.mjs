import {
  ACTION_VERSION,
  CISA_KEV_FEED_URL,
  ENISA_EUVD_EXPLOITED_URL,
  FEED_TIMEOUT_MS,
  MAX_SCAN_COMPONENTS,
  MAX_VULN_DETAIL_CONCURRENCY,
  MAX_VULN_DETAIL_FETCHES,
  OSV_BATCH_SIZE,
  OSV_ECOSYSTEM_NAMES,
  OSV_QUERYBATCH_URL,
  OSV_VULN_DETAIL_BASE_URL,
  SEVERITY_ORDER,
} from "./constants.mjs";
import { isPlainRecord, readString } from "./utils.mjs";

const CVE_EXACT_RE = /^CVE-\d{4}-\d{4,}$/iu;
const CVE_EXTRACT_RE = /CVE-\d{4}-\d{4,}/giu;

const CVSS3_AV = Object.freeze({ A: 0.62, L: 0.55, N: 0.85, P: 0.2 });
const CVSS3_AC = Object.freeze({ H: 0.44, L: 0.77 });
const CVSS3_UI = Object.freeze({ N: 0.85, R: 0.62 });
const CVSS3_CIA = Object.freeze({ H: 0.56, L: 0.22, N: 0 });

const DEFAULT_HEADERS = Object.freeze({
  Accept: "application/json",
  "User-Agent": `cravigil-sbom-action/${ACTION_VERSION}`,
});

const parseKevCatalog = (payload) => {
  const map = new Map();

  if (!isPlainRecord(payload) || !Array.isArray(payload.vulnerabilities)) {
    return map;
  }

  for (const item of payload.vulnerabilities) {
    if (!isPlainRecord(item)) {
      continue;
    }

    const cveId = readString(item.cveID).toUpperCase();

    if (!cveId) {
      continue;
    }

    map.set(cveId, {
      cveId,
      dateAdded: readString(item.dateAdded),
      dueDate: readString(item.dueDate),
      knownRansomwareCampaignUse: readString(
        item.knownRansomwareCampaignUse,
        "Unknown"
      ),
      product: readString(item.product),
      requiredAction: readString(item.requiredAction),
      vendorProject: readString(item.vendorProject),
      vulnerabilityName: readString(item.vulnerabilityName),
    });
  }

  return map;
};

export const fetchCisaKevFeed = async ({
  fetchImpl = fetch,
  timeoutMs = FEED_TIMEOUT_MS,
} = {}) => {
  try {
    const response = await fetchImpl(CISA_KEV_FEED_URL, {
      headers: DEFAULT_HEADERS,
      method: "GET",
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      return {
        error: `CISA KEV feed returned HTTP ${response.status}`,
        records: new Map(),
        status: "degraded",
      };
    }

    const payload = await response.json();
    const records = parseKevCatalog(payload);

    if (records.size === 0) {
      return {
        error: "CISA KEV feed returned an empty or unrecognized catalog",
        records: new Map(),
        status: "degraded",
      };
    }

    return { error: null, records, status: "live" };
  } catch (error) {
    return {
      error: `CISA KEV feed unreachable (${error?.name || "Error"})`,
      records: new Map(),
      status: "degraded",
    };
  }
};

const extractCveIdsFromUnknown = (value) => {
  const cves = new Set();

  const collect = (raw) => {
    const matches = raw.match(CVE_EXTRACT_RE);

    if (matches) {
      for (const match of matches) {
        cves.add(match.toUpperCase());
      }
    }
  };

  if (typeof value === "string") {
    collect(value);
  } else if (Array.isArray(value)) {
    for (const entry of value) {
      if (typeof entry === "string") {
        collect(entry);
      }
    }
  }

  return [...cves];
};

const extractEuvdItemsArray = (payload) => {
  if (Array.isArray(payload)) {
    return payload;
  }

  if (!isPlainRecord(payload)) {
    return [];
  }

  if (Array.isArray(payload.items)) {
    return payload.items;
  }

  if (Array.isArray(payload.vulnerabilities)) {
    return payload.vulnerabilities;
  }

  if (Array.isArray(payload.results)) {
    return payload.results;
  }

  return [];
};

const parseEnisaEuvdCatalog = (payload) => {
  const map = new Map();
  const items = extractEuvdItemsArray(payload);

  for (const item of items) {
    if (!isPlainRecord(item)) {
      continue;
    }

    const euvdId = readString(item.id ?? item.euvdId).toUpperCase();

    if (!euvdId) {
      continue;
    }

    const cveSet = new Set([
      ...extractCveIdsFromUnknown(item.aliases),
      ...extractCveIdsFromUnknown(item.cveId),
      ...extractCveIdsFromUnknown(item.cves),
      ...extractCveIdsFromUnknown(item.id),
    ]);
    const cveIds = [...cveSet].sort((a, b) => a.localeCompare(b));
    const rawScore = Number(item.baseScore ?? item.cvssScore);
    const cvssScore =
      Number.isFinite(rawScore) && rawScore > 0 ? rawScore : null;

    const record = {
      cveIds,
      cvssScore,
      datePublished: readString(item.datePublished ?? item.dateUpdated),
      description: readString(item.description).slice(0, 320),
      euvdId,
      exploited: true,
    };

    map.set(euvdId, record);

    for (const cveId of cveIds) {
      map.set(cveId, record);
    }
  }

  return map;
};

export const fetchEnisaEuvdFeed = async ({
  fetchImpl = fetch,
  timeoutMs = FEED_TIMEOUT_MS,
} = {}) => {
  try {
    const response = await fetchImpl(ENISA_EUVD_EXPLOITED_URL, {
      headers: DEFAULT_HEADERS,
      method: "GET",
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      return {
        error: `ENISA EUVD feed returned HTTP ${response.status}`,
        records: new Map(),
        status: "degraded",
      };
    }

    const payload = await response.json();
    const records = parseEnisaEuvdCatalog(payload);

    if (records.size === 0) {
      return {
        error: "ENISA EUVD feed returned an empty or unrecognized catalog",
        records: new Map(),
        status: "degraded",
      };
    }

    return { error: null, records, status: "live" };
  } catch (error) {
    return {
      error: `ENISA EUVD feed unreachable (${error?.name || "Error"})`,
      records: new Map(),
      status: "degraded",
    };
  }
};

const buildOsvQueryForComponent = (component) => {
  if (!component.isExactVersion || component.version.length === 0) {
    return null;
  }

  if (component.purl?.includes("@")) {
    return {
      package: { purl: component.purl },
    };
  }

  const ecosystem = OSV_ECOSYSTEM_NAMES[component.ecosystem];

  if (!ecosystem) {
    return null;
  }

  const version =
    component.ecosystem === "golang" && component.version.startsWith("v")
      ? component.version.slice(1)
      : component.version;

  return {
    package: { ecosystem, name: component.name },
    version,
  };
};

const resolveCvss3PrWeight = (prMetric, scopeChanged) => {
  if (prMetric === "N") {
    return 0.85;
  }

  if (prMetric === "L") {
    return scopeChanged ? 0.68 : 0.62;
  }

  if (prMetric === "H") {
    return scopeChanged ? 0.5 : 0.27;
  }

  return undefined;
};

const computeCvss3BaseScore = (vector) => {
  if (!vector.startsWith("CVSS:3.")) {
    return null;
  }

  const metrics = {};

  for (const part of vector.split("/").slice(1)) {
    const colon = part.indexOf(":");

    if (colon > 0) {
      metrics[part.slice(0, colon)] = part.slice(colon + 1);
    }
  }

  const scopeChanged = metrics.S === "C";
  const weights = [
    CVSS3_AV[metrics.AV ?? ""],
    CVSS3_AC[metrics.AC ?? ""],
    resolveCvss3PrWeight(metrics.PR, scopeChanged),
    CVSS3_UI[metrics.UI ?? ""],
    CVSS3_CIA[metrics.C ?? ""],
    CVSS3_CIA[metrics.I ?? ""],
    CVSS3_CIA[metrics.A ?? ""],
  ];

  if (weights.some((weight) => weight === undefined)) {
    return null;
  }

  const [av, ac, pr, ui, c, i, a] = weights;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);

  if (iss <= 0) {
    return 0;
  }

  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;
  const rawScore = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);

  return Math.ceil(rawScore * 10) / 10;
};

const severityFromScore = (score) => {
  if (score >= 9) {
    return "CRITICAL";
  }

  if (score >= 7) {
    return "HIGH";
  }

  if (score >= 4) {
    return "MEDIUM";
  }

  return "LOW";
};

const normalizeSeverityLabel = (raw) => {
  const upper = raw.trim().toUpperCase();

  if (upper === "CRITICAL") {
    return "CRITICAL";
  }

  if (upper === "HIGH") {
    return "HIGH";
  }

  if (upper === "MODERATE" || upper === "MEDIUM") {
    return "MEDIUM";
  }

  if (upper === "LOW") {
    return "LOW";
  }

  return "UNKNOWN";
};

const extractFixedVersions = (affected) => {
  if (!Array.isArray(affected)) {
    return [];
  }

  const fixed = new Set();

  for (const entry of affected) {
    if (!isPlainRecord(entry) || !Array.isArray(entry.ranges)) {
      continue;
    }

    for (const range of entry.ranges) {
      if (!isPlainRecord(range) || !Array.isArray(range.events)) {
        continue;
      }

      for (const event of range.events) {
        if (isPlainRecord(event)) {
          const version = readString(event.fixed);

          if (version) {
            fixed.add(version);
          }
        }
      }
    }
  }

  return [...fixed].sort((a, b) => a.localeCompare(b));
};

const extractOsvSeverity = (payload) => {
  let bestScore = null;

  if (Array.isArray(payload.severity)) {
    for (const entry of payload.severity) {
      if (!isPlainRecord(entry)) {
        continue;
      }

      const rawScore = readString(entry.score);
      const numeric = Number(rawScore);
      const score =
        Number.isFinite(numeric) && rawScore.length > 0
          ? numeric
          : computeCvss3BaseScore(rawScore);

      if (score !== null && (bestScore === null || score > bestScore)) {
        bestScore = score;
      }
    }
  }

  if (bestScore !== null) {
    return { cvssScore: bestScore, severity: severityFromScore(bestScore) };
  }

  if (isPlainRecord(payload.database_specific)) {
    const dbSev = readString(payload.database_specific.severity);

    if (dbSev) {
      return { cvssScore: null, severity: normalizeSeverityLabel(dbSev) };
    }
  }

  return { cvssScore: null, severity: "UNKNOWN" };
};

const parseOsvVulnDetail = (id, payload) => {
  const defaultRef = `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;

  if (!isPlainRecord(payload)) {
    return {
      aliases: [],
      cveIds: CVE_EXACT_RE.test(id) ? [id.toUpperCase()] : [],
      cvssScore: null,
      fixedVersions: [],
      id,
      referenceUrl: defaultRef,
      severity: "UNKNOWN",
      summary: "Vulnerability reported by OSV.dev.",
    };
  }

  const aliases = Array.isArray(payload.aliases)
    ? payload.aliases.map((alias) => readString(alias)).filter(Boolean)
    : [];

  const cveSet = new Set();

  if (CVE_EXACT_RE.test(id)) {
    cveSet.add(id.toUpperCase());
  }

  for (const alias of aliases) {
    if (CVE_EXACT_RE.test(alias)) {
      cveSet.add(alias.toUpperCase());
    }
  }

  const { cvssScore, severity } = extractOsvSeverity(payload);
  const summary =
    readString(payload.summary) ||
    readString(payload.details).slice(0, 240) ||
    "Vulnerability reported by OSV.dev.";

  let referenceUrl = defaultRef;

  if (Array.isArray(payload.references)) {
    for (const ref of payload.references) {
      if (isPlainRecord(ref)) {
        const url = readString(ref.url);

        if (url.startsWith("https://")) {
          referenceUrl = url;
          break;
        }
      }
    }
  }

  return {
    aliases,
    cveIds: [...cveSet].sort((a, b) => a.localeCompare(b)),
    cvssScore,
    fixedVersions: extractFixedVersions(payload.affected),
    id: readString(payload.id, id),
    referenceUrl,
    severity,
    summary,
  };
};

const fetchOsvBatchChunk = async (queries, fetchImpl, timeoutMs) => {
  try {
    const response = await fetchImpl(OSV_QUERYBATCH_URL, {
      body: JSON.stringify({ queries }),
      headers: {
        ...DEFAULT_HEADERS,
        "Content-Type": "application/json",
      },
      method: "POST",
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      return {
        error: `OSV.dev querybatch returned HTTP ${response.status}`,
        ok: false,
        vulnIdLists: queries.map(() => []),
      };
    }

    const payload = await response.json();

    if (!isPlainRecord(payload) || !Array.isArray(payload.results)) {
      return {
        error: "OSV.dev querybatch returned an unexpected JSON shape",
        ok: false,
        vulnIdLists: queries.map(() => []),
      };
    }

    const vulnIdLists = queries.map((_query, index) => {
      const resultItem = payload.results[index];

      if (!isPlainRecord(resultItem) || !Array.isArray(resultItem.vulns)) {
        return [];
      }

      return resultItem.vulns
        .map((vuln) => (isPlainRecord(vuln) ? readString(vuln.id) : ""))
        .filter(Boolean);
    });

    return { error: null, ok: true, vulnIdLists };
  } catch (error) {
    return {
      error: `OSV.dev querybatch unreachable (${error?.name || "Error"})`,
      ok: false,
      vulnIdLists: queries.map(() => []),
    };
  }
};

const fetchSingleOsvVulnDetail = async (vulnId, fetchImpl, timeoutMs) => {
  try {
    const response = await fetchImpl(
      `${OSV_VULN_DETAIL_BASE_URL}/${encodeURIComponent(vulnId)}`,
      {
        headers: DEFAULT_HEADERS,
        method: "GET",
        signal: AbortSignal.timeout(timeoutMs),
      }
    );

    if (!response.ok) {
      return parseOsvVulnDetail(vulnId, null);
    }

    const payload = await response.json();

    return parseOsvVulnDetail(vulnId, payload);
  } catch {
    return parseOsvVulnDetail(vulnId, null);
  }
};

const fetchDetailsInWaves = async (ids, fetchImpl, timeoutMs) => {
  const detailsById = new Map();

  for (
    let offset = 0;
    offset < ids.length;
    offset += MAX_VULN_DETAIL_CONCURRENCY
  ) {
    const wave = ids.slice(offset, offset + MAX_VULN_DETAIL_CONCURRENCY);
    const fetched = await Promise.all(
      wave.map((vulnId) =>
        fetchSingleOsvVulnDetail(vulnId, fetchImpl, timeoutMs)
      )
    );

    for (const detail of fetched) {
      detailsById.set(detail.id, detail);
    }
  }

  return detailsById;
};

const matchKevRecord = (cveIds, kevRecords) => {
  for (const cveId of cveIds) {
    const entry = kevRecords.get(cveId);

    if (entry) {
      return entry;
    }
  }

  return undefined;
};

const matchEuvdRecord = (detailId, cveIds, aliases, euvdRecords) => {
  for (const candidate of [detailId, ...cveIds, ...aliases]) {
    const entry = euvdRecords.get(candidate.toUpperCase());

    if (entry) {
      return entry;
    }
  }

  return undefined;
};

export const enrichVulnerabilities = async (
  components,
  { fetchImpl = fetch, timeoutMs = FEED_TIMEOUT_MS } = {}
) => {
  const boundedComponents = components.slice(0, MAX_SCAN_COMPONENTS);
  const queryTargets = [];

  for (const component of boundedComponents) {
    const query = buildOsvQueryForComponent(component);

    if (query) {
      queryTargets.push({ component, query });
    }
  }

  const kevPromise = fetchCisaKevFeed({ fetchImpl, timeoutMs });
  const euvdPromise = fetchEnisaEuvdFeed({ fetchImpl, timeoutMs });
  const feedWarnings = [];

  if (queryTargets.length === 0) {
    const [kevResult, euvdResult] = await Promise.all([
      kevPromise,
      euvdPromise,
    ]);

    if (kevResult.status === "degraded") {
      feedWarnings.push(
        `${kevResult.error || "CISA KEV feed degraded"}; active-exploitation verification is incomplete.`
      );
    }

    if (euvdResult.status === "degraded") {
      feedWarnings.push(
        `${euvdResult.error || "ENISA EUVD feed degraded"}; EU exploited vulnerability verification is incomplete.`
      );
    }

    return {
      enrichmentTruncated: false,
      euvdFeedStatus: euvdResult.status,
      euvdMatchCount: 0,
      feedWarnings,
      findings: [],
      kevFeedStatus: kevResult.status,
      kevMatchCount: 0,
      osvFeedStatus: "skipped",
      queriedComponentCount: 0,
      uniqueVulnerabilityCount: 0,
    };
  }

  const chunks = [];

  for (let i = 0; i < queryTargets.length; i += OSV_BATCH_SIZE) {
    chunks.push(queryTargets.slice(i, i + OSV_BATCH_SIZE));
  }

  const [kevResult, euvdResult, batchResults] = await Promise.all([
    kevPromise,
    euvdPromise,
    Promise.all(
      chunks.map((chunk) =>
        fetchOsvBatchChunk(
          chunk.map((item) => item.query),
          fetchImpl,
          timeoutMs
        )
      )
    ),
  ]);

  if (kevResult.status === "degraded") {
    feedWarnings.push(
      `${kevResult.error || "CISA KEV feed degraded"}; active-exploitation KEV verification is incomplete.`
    );
  }

  if (euvdResult.status === "degraded") {
    feedWarnings.push(
      `${euvdResult.error || "ENISA EUVD feed degraded"}; EU exploited vulnerability verification is incomplete.`
    );
  }

  let anyBatchFailed = false;
  let firstOsvError = null;
  const componentToVulnIds = new Map();
  const uniqueVulnIds = new Set();

  for (const [chunkIndex, batchResult] of batchResults.entries()) {
    if (!batchResult.ok) {
      anyBatchFailed = true;

      if (!firstOsvError && batchResult.error) {
        firstOsvError = batchResult.error;
      }
    }

    const chunk = chunks[chunkIndex];

    if (!chunk) {
      continue;
    }

    for (const [itemIndex, vulnIds] of batchResult.vulnIdLists.entries()) {
      const target = chunk[itemIndex];

      if (!target || vulnIds.length === 0) {
        continue;
      }

      componentToVulnIds.set(target.component, vulnIds);

      for (const vulnId of vulnIds) {
        uniqueVulnIds.add(vulnId);
      }
    }
  }

  if (anyBatchFailed) {
    feedWarnings.push(
      `${firstOsvError || "OSV.dev querybatch failed"}; vulnerability coverage is incomplete.`
    );
  }

  const allUniqueIds = [...uniqueVulnIds];
  const enrichmentTruncated = allUniqueIds.length > MAX_VULN_DETAIL_FETCHES;

  if (enrichmentTruncated) {
    feedWarnings.push(
      `OSV detail enrichment capped at ${MAX_VULN_DETAIL_FETCHES} of ${allUniqueIds.length} unique advisories.`
    );
  }

  const idsToFetch = allUniqueIds.slice(0, MAX_VULN_DETAIL_FETCHES);
  const detailsById = await fetchDetailsInWaves(
    idsToFetch,
    fetchImpl,
    timeoutMs
  );

  const findings = [];
  const seenFindingKeys = new Set();

  for (const [component, vulnIds] of componentToVulnIds.entries()) {
    for (const vulnId of vulnIds) {
      const dedupeKey = `${component.bomRef}::${vulnId}`;

      if (seenFindingKeys.has(dedupeKey)) {
        continue;
      }

      seenFindingKeys.add(dedupeKey);

      const detail =
        detailsById.get(vulnId) ?? parseOsvVulnDetail(vulnId, null);
      const matchedKev = matchKevRecord(detail.cveIds, kevResult.records);
      const matchedEuvd = matchEuvdRecord(
        detail.id,
        detail.cveIds,
        detail.aliases,
        euvdResult.records
      );

      findings.push({
        aliases: detail.aliases,
        componentBomRef: component.bomRef,
        componentName: component.name,
        componentPurl: component.purl,
        componentSourceFiles: component.sourceFiles ?? [],
        componentVersion: component.version,
        cveIds: detail.cveIds,
        cvssScore: detail.cvssScore,
        ...(matchedEuvd ? { euvd: matchedEuvd } : {}),
        fixedVersions: detail.fixedVersions,
        id: detail.id,
        isEuvdExploited: Boolean(matchedEuvd),
        isKev: Boolean(matchedKev),
        ...(matchedKev ? { kev: matchedKev } : {}),
        referenceUrl: detail.referenceUrl,
        severity: detail.severity,
        summary: detail.summary,
      });
    }
  }

  findings.sort((a, b) => {
    const aExploited = a.isKev || a.isEuvdExploited;
    const bExploited = b.isKev || b.isEuvdExploited;

    if (aExploited !== bExploited) {
      return aExploited ? -1 : 1;
    }

    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];

    if (sevDiff !== 0) {
      return sevDiff;
    }

    return a.id.localeCompare(b.id);
  });

  const kevMatchCount = findings.filter((finding) => finding.isKev).length;
  const euvdMatchCount = findings.filter(
    (finding) => finding.isEuvdExploited
  ).length;

  return {
    enrichmentTruncated,
    euvdFeedStatus: euvdResult.status,
    euvdMatchCount,
    feedWarnings,
    findings,
    kevFeedStatus: kevResult.status,
    kevMatchCount,
    osvFeedStatus: anyBatchFailed ? "degraded" : "live",
    queriedComponentCount: queryTargets.length,
    uniqueVulnerabilityCount: allUniqueIds.length,
  };
};
