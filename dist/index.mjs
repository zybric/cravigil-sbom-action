// CRAVigil EU CRA SBOM & KEV Check — Built Artifact
// License: MIT (Copyright (c) 2026 Zybric)
// Generated deterministically by scripts/build.mjs — do not edit manually.
import { randomBytes, randomUUID } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { appendFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// --- constants.mjs ---

const ACTION_NAME = "CRAVigil EU CRA SBOM & KEV Check";
const ACTION_VERSION = "1.1.0";

const DEFAULT_CRAVIGIL_API_URL =
  "https://cravigil.zybric.com/api/cra/ingest";
const CRAVIGIL_HOME_URL = "https://cravigil.zybric.com";
const CRAVIGIL_CHECKER_URL = "https://cravigil.zybric.com/check";
const CRAVIGIL_PRICING_URL = "https://cravigil.zybric.com/pricing";

const CISA_KEV_FEED_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const ENISA_EUVD_EXPLOITED_URL =
  "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities";
const OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_DETAIL_BASE_URL = "https://api.osv.dev/v1/vulns";

const MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024;
const MAX_FILE_LINES = 250_000;
const MAX_SCANNED_FILES = 50;
const MAX_WALK_ENTRIES = 10_000;
const MAX_WALK_DEPTH = 12;
const MAX_SCAN_COMPONENTS = 500;
const MAX_INGEST_CONTENT_CHARS = 1_900_000;

const FEED_TIMEOUT_MS = 10_000;
const INGEST_TIMEOUT_MS = 15_000;
const OSV_BATCH_SIZE = 100;
const MAX_VULN_DETAIL_FETCHES = 40;
const MAX_VULN_DETAIL_CONCURRENCY = 10;

const IGNORED_DIRECTORY_NAMES = new Set([
  ".git",
  "node_modules",
  "dist",
  "target",
  "vendor",
  ".next",
  ".nuxt",
  ".venv",
  "venv",
  "__pycache__",
  ".turbo",
  ".cache",
  "build",
  "out",
]);

const STRONG_HASH_ALGORITHMS = new Set([
  "SHA-256",
  "SHA-384",
  "SHA-512",
]);

const GRADE_RANK = Object.freeze({
  A: 5,
  B: 4,
  C: 3,
  D: 2,
  F: 1,
});

const SEVERITY_ORDER = Object.freeze({
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  UNKNOWN: 4,
});

const OSV_ECOSYSTEM_NAMES = Object.freeze({
  cargo: "crates.io",
  golang: "Go",
  maven: "Maven",
  npm: "npm",
  nuget: "NuGet",
  pypi: "PyPI",
  rubygems: "RubyGems",
});

const PURL_TYPE_TO_ECOSYSTEM = Object.freeze({
  cargo: "cargo",
  gem: "rubygems",
  golang: "golang",
  maven: "maven",
  npm: "npm",
  nuget: "nuget",
  pypi: "pypi",
});

const HASH_ALG_MAP = Object.freeze({
  "md-5": "MD5",
  md5: "MD5",
  "sha-1": "SHA-1",
  sha1: "SHA-1",
  "sha-256": "SHA-256",
  sha256: "SHA-256",
  "sha-384": "SHA-384",
  sha384: "SHA-384",
  "sha-512": "SHA-512",
  sha512: "SHA-512",
});

const NATIVE_INGEST_FORMATS = new Set([
  "package-lock",
  "pnpm-lock",
  "cargo-lock",
  "go-mod",
  "requirements-txt",
  "cyclonedx",
]);

// --- utils.mjs ---

const SRI_TOKEN_RE =
  /^(?<alg>sha512|sha384|sha256|sha1)-(?<digest>[A-Za-z0-9+/=]+)$/u;

const isPlainRecord = (value) =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const readString = (value, fallback = "") =>
  typeof value === "string" ? value.trim() : fallback;

const readNonEmptyString = (value) => {
  if (typeof value !== "string") {
    return undefined;
  }

  const trimmed = value.trim();

  return trimmed.length > 0 ? trimmed : undefined;
};

const stripQuotes = (value) => {
  const trimmed = value.trim();

  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith('"') && trimmed.endsWith('"')))
  ) {
    return trimmed.slice(1, -1);
  }

  return trimmed;
};

const normalizeHashAlg = (raw) => {
  if (typeof raw !== "string") {
    return undefined;
  }

  return HASH_ALG_MAP[raw.trim().toLowerCase()];
};

const parseSriHashes = (integrity) => {
  const text = readNonEmptyString(integrity);

  if (!text) {
    return [];
  }

  const hashes = [];

  for (const token of text.split(/\s+/u)) {
    const match = token.match(SRI_TOKEN_RE);
    const rawAlg = match?.groups?.alg;
    const rawDigest = match?.groups?.digest;

    if (!rawAlg || !rawDigest) {
      continue;
    }

    const alg = normalizeHashAlg(rawAlg);

    if (!alg) {
      continue;
    }

    const hex = Buffer.from(rawDigest, "base64").toString("hex");

    if (hex.length > 0) {
      hashes.push({ alg, content: hex });
    }
  }

  return hashes;
};

const buildNpmPurl = (name, version) => {
  if (!name || !version) {
    return undefined;
  }

  if (name.startsWith("@")) {
    const slashIndex = name.indexOf("/");

    if (slashIndex > 1 && slashIndex < name.length - 1) {
      const scope = encodeURIComponent(name.slice(0, slashIndex));
      const pkg = encodeURIComponent(name.slice(slashIndex + 1));

      return `pkg:npm/${scope}/${pkg}@${encodeURIComponent(version)}`;
    }
  }

  return `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
};

const buildCargoPurl = (name, version) =>
  name && version
    ? `pkg:cargo/${encodeURIComponent(name)}@${encodeURIComponent(version)}`
    : undefined;

const buildGoPurl = (mod, version) => {
  if (!mod || !version) {
    return undefined;
  }

  const encodedPath = mod
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");

  return `pkg:golang/${encodedPath}@${encodeURIComponent(version)}`;
};

const normalizePypiName = (name) =>
  name
    .trim()
    .toLowerCase()
    .replaceAll(/[._-]+/gu, "-");

const buildPypiPurl = (name, version) => {
  const normalized = normalizePypiName(name);

  if (!normalized || !version) {
    return undefined;
  }

  return `pkg:pypi/${encodeURIComponent(normalized)}@${encodeURIComponent(version)}`;
};

const inferEcosystemFromPurl = (purl) => {
  if (typeof purl !== "string" || !purl.startsWith("pkg:")) {
    return "generic";
  }

  const slashIndex = purl.indexOf("/");

  if (slashIndex <= 4) {
    return "generic";
  }

  const purlType = purl.slice(4, slashIndex).toLowerCase();

  return PURL_TYPE_TO_ECOSYSTEM[purlType] ?? "generic";
};

const toPosixRelativePath = (workspaceRoot, absolutePath) => {
  const rel = path.relative(workspaceRoot, absolutePath);

  return rel.split(path.sep).join("/");
};

const escapeMarkdownCell = (value) => {
  const str = String(value ?? "");

  return str
    .replaceAll(/\r?\n/gu, " ")
    .replaceAll(/[\u0000-\u001F\u007F]/gu, "")
    .replaceAll("\\", "\\\\")
    .replaceAll("|", "\\|")
    .replaceAll("`", "\\`")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("[", "\\[")
    .replaceAll("]", "\\]")
    .trim();
};

const escapeMarkdownInline = (value) =>
  escapeMarkdownCell(value).replaceAll("*", "\\*").replaceAll("_", "\\_");

const escapeGitHubCommandValue = (value) =>
  String(value ?? "")
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A");

const redactSecret = (text, secret) => {
  const raw = String(text ?? "");

  if (!secret || typeof secret !== "string") {
    return raw;
  }

  let cleaned = raw;

  for (const part of secret.split(/\r?\n/u)) {
    const trimmed = part.trim();

    if (trimmed.length >= 4) {
      cleaned = cleaned.replaceAll(trimmed, "***");
    }
  }

  if (secret.length >= 4) {
    cleaned = cleaned.replaceAll(secret, "***");
  }

  return cleaned;
};

const parseBooleanInput = (raw, defaultValue) => {
  const normalized = readString(raw).toLowerCase();

  if (normalized.length === 0) {
    return defaultValue;
  }

  if (normalized === "true" || normalized === "1" || normalized === "yes") {
    return true;
  }

  if (normalized === "false" || normalized === "0" || normalized === "no") {
    return false;
  }

  throw new Error(
    `Invalid boolean value "${raw}". Expected "true" or "false".`
  );
};

// --- security.mjs ---

const BLOCKED_HOSTNAMES = new Set([
  "instance-data",
  "ip6-localhost",
  "ip6-loopback",
  "localhost",
  "localhost.localdomain",
  "metadata",
  "metadata.goog",
  "metadata.google.internal",
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  ".home.arpa",
  ".internal",
  ".local",
  ".localdomain",
  ".localhost",
];

const IPV4_DOTTED_RE =
  /^(?<a>\d{1,3})\.(?<b>\d{1,3})\.(?<c>\d{1,3})\.(?<d>\d{1,3})$/u;
const NUMERIC_OR_HEX_HOST_RE = /^(?:0x[0-9a-f]+|\d+)$/iu;
const NON_CANONICAL_IPV4_RE =
  /^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){1,3}$/iu;

const isPathInsideRoot = (realRoot, candidatePath) => {
  const relative = path.relative(realRoot, candidatePath);

  return (
    relative === "" ||
    (!relative.startsWith("..") && !path.isAbsolute(relative))
  );
};

const resolveSafeWorkspacePath = (
  workspaceRoot,
  rawTargetPath,
  { mustExist = true, label = "path" } = {}
) => {
  if (typeof rawTargetPath !== "string" || rawTargetPath.includes("\0")) {
    throw new Error(`Invalid ${label}: path contains forbidden null bytes.`);
  }

  const trimmed = rawTargetPath.trim();

  if (trimmed.length === 0) {
    throw new Error(`Invalid ${label}: path cannot be empty.`);
  }

  const realRoot = realpathSync(path.resolve(workspaceRoot));
  const resolvedCandidate = path.resolve(realRoot, trimmed);

  if (!isPathInsideRoot(realRoot, resolvedCandidate)) {
    throw new Error(
      `Security error: ${label} "${trimmed}" resolves outside the workspace root.`
    );
  }

  if (existsSync(resolvedCandidate)) {
    const realTarget = realpathSync(resolvedCandidate);

    if (!isPathInsideRoot(realRoot, realTarget)) {
      throw new Error(
        `Security error: ${label} "${trimmed}" escapes the workspace root via symlink.`
      );
    }

    return {
      absolutePath: realTarget,
      realRoot,
      relativePath: path
        .relative(realRoot, realTarget)
        .split(path.sep)
        .join("/"),
    };
  }

  if (mustExist) {
    throw new Error(`Target ${label} does not exist: "${trimmed}".`);
  }

  let cursor = resolvedCandidate;

  while (!existsSync(cursor)) {
    const parent = path.dirname(cursor);

    if (parent === cursor) {
      throw new Error(
        `Security error: unable to verify ancestor directory for ${label} "${trimmed}".`
      );
    }

    cursor = parent;
  }

  const realAncestor = realpathSync(cursor);

  if (!isPathInsideRoot(realRoot, realAncestor)) {
    throw new Error(
      `Security error: ${label} "${trimmed}" escapes the workspace root via parent symlink.`
    );
  }

  const suffix = path.relative(cursor, resolvedCandidate);
  const finalAbsolute = path.resolve(realAncestor, suffix);

  if (!isPathInsideRoot(realRoot, finalAbsolute)) {
    throw new Error(
      `Security error: ${label} "${trimmed}" resolves outside the workspace root.`
    );
  }

  try {
    const stat = lstatSync(resolvedCandidate);

    if (stat.isSymbolicLink()) {
      throw new Error(
        `Security error: ${label} "${trimmed}" is a dangling symlink.`
      );
    }
  } catch (error) {
    if (error?.code !== "ENOENT") {
      throw error;
    }
  }

  return {
    absolutePath: finalAbsolute,
    realRoot,
    relativePath: path
      .relative(realRoot, finalAbsolute)
      .split(path.sep)
      .join("/"),
  };
};

const parseIpv4Octets = (host) => {
  const match = host.match(IPV4_DOTTED_RE);
  const { a, b, c, d } = match?.groups ?? {};

  if (!a || !b || !c || !d) {
    return null;
  }

  const octets = [a, b, c, d].map(Number);

  if (
    octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)
  ) {
    return null;
  }

  return octets;
};

const isPrivateOrReservedIpv4Prefix = (a, b) => {
  if (a === 0 || a === 10 || a === 127 || a >= 224) {
    return true;
  }

  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }

  if (a === 169 && b === 254) {
    return true;
  }

  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }

  return (a === 192 && b === 168) || (a === 198 && (b === 18 || b === 19));
};

const isDocumentationIpv4 = (a, b, c) =>
  (a === 192 && b === 0 && (c === 0 || c === 2)) ||
  (a === 198 && b === 51 && c === 100) ||
  (a === 203 && b === 0 && c === 113);

const isBlockedIpv4Octets = (octets) => {
  const [a, b, c] = octets;

  return isPrivateOrReservedIpv4Prefix(a, b) || isDocumentationIpv4(a, b, c);
};

const normalizeIpv4EmbeddedIpv6 = (lower) => {
  const lastColon = lower.lastIndexOf(":");

  if (lastColon === -1 || !lower.slice(lastColon + 1).includes(".")) {
    return lower;
  }

  const ipv4 = parseIpv4Octets(lower.slice(lastColon + 1));

  if (!ipv4) {
    return null;
  }

  const high = (ipv4[0] * 256 + ipv4[1]).toString(16);
  const low = (ipv4[2] * 256 + ipv4[3]).toString(16);

  return `${lower.slice(0, lastColon)}:${high}:${low}`;
};

const expandIpv6ToGroups = (rawIpv6) => {
  const normalized = normalizeIpv4EmbeddedIpv6(rawIpv6.toLowerCase());

  if (!normalized) {
    return null;
  }

  const halves = normalized.split("::");

  if (halves.length > 2) {
    return null;
  }

  const leftParts = halves[0] ? halves[0].split(":") : [];
  const rightParts =
    halves.length === 2 && halves[1] ? halves[1].split(":") : [];

  const missingCount = 8 - (leftParts.length + rightParts.length);

  if (
    (halves.length === 1 && missingCount !== 0) ||
    (halves.length === 2 && missingCount < 0)
  ) {
    return null;
  }

  const fullParts = [
    ...leftParts,
    ...Array.from({ length: Math.max(0, missingCount) }, () => "0"),
    ...rightParts,
  ];

  if (fullParts.length !== 8) {
    return null;
  }

  const groups = [];

  for (const part of fullParts) {
    if (!/^[0-9a-f]{1,4}$/u.test(part)) {
      return null;
    }

    groups.push(Number.parseInt(part, 16));
  }

  return groups;
};

const isRestrictedIpv6Prefix = (groups) => {
  const first = groups[0] ?? 0;
  const second = groups[1] ?? 0;
  const third = groups[2] ?? 0;

  if (
    first === 0x00_64 &&
    second === 0xff_9b &&
    (third === 0x00_01 || groups.slice(2, 6).every((group) => group === 0))
  ) {
    return true;
  }

  if (first === 0x20_02) {
    return true;
  }

  if (first >= 0xfc_00 || (first >= 0xfe_80 && first <= 0xfe_bf)) {
    return true;
  }

  return first === 0x20_01 && second === 0x0d_b8;
};

const isBlockedIpv6 = (rawIpv6) => {
  const groups = expandIpv6ToGroups(rawIpv6);

  if (!groups) {
    return true;
  }

  if (groups.every((group) => group === 0)) {
    return true;
  }

  const isLoopback =
    groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1;

  if (isLoopback) {
    return true;
  }

  const isIpv4Mapped =
    groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xff_ff;

  if (isIpv4Mapped) {
    const g6 = groups[6] ?? 0;
    const g7 = groups[7] ?? 0;

    return isBlockedIpv4Octets([
      Math.floor(g6 / 256) % 256,
      g6 % 256,
      Math.floor(g7 / 256) % 256,
      g7 % 256,
    ]);
  }

  return isRestrictedIpv6Prefix(groups);
};

const isBlockedIpAddress = (rawIp) => {
  const trimmed = String(rawIp ?? "").trim();

  if (!trimmed) {
    return true;
  }

  if (trimmed.includes(":")) {
    return isBlockedIpv6(trimmed);
  }

  const ipv4Octets = parseIpv4Octets(trimmed);

  if (!ipv4Octets) {
    return true;
  }

  return isBlockedIpv4Octets(ipv4Octets);
};

const validateHttpsHost = (rawHost) => {
  if (!rawHost) {
    return "API URL must specify a host.";
  }

  if (
    BLOCKED_HOSTNAMES.has(rawHost) ||
    BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => rawHost.endsWith(suffix))
  ) {
    return "Local and internal API hosts are not permitted.";
  }

  if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
    return isBlockedIpv6(rawHost.slice(1, -1))
      ? "Private, loopback, NAT64, 6to4, or link-local IPv6 addresses are not permitted."
      : null;
  }

  if (rawHost.includes(":")) {
    return isBlockedIpv6(rawHost)
      ? "Private, loopback, NAT64, 6to4, or link-local IPv6 addresses are not permitted."
      : null;
  }

  if (NUMERIC_OR_HEX_HOST_RE.test(rawHost)) {
    return "Numeric or obfuscated IP hosts are not permitted.";
  }

  const ipv4Octets = parseIpv4Octets(rawHost);

  if (ipv4Octets) {
    return isBlockedIpv4Octets(ipv4Octets)
      ? "Private, loopback, link-local, or CGNAT IPv4 addresses are not permitted."
      : null;
  }

  if (NON_CANONICAL_IPV4_RE.test(rawHost)) {
    return "Non-canonical IP hosts are not permitted.";
  }

  if (!rawHost.includes(".")) {
    return "API URL host must be a fully qualified public domain name.";
  }

  return null;
};

const validateSafeHttpsUrl = (rawUrl) => {
  const trimmed = String(rawUrl ?? "").trim();

  if (trimmed.length === 0) {
    return { ok: false, reason: "API URL cannot be empty." };
  }

  let parsed;

  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "API URL is not a valid URL." };
  }

  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "API URL must use the https: protocol." };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      reason: "API URL must not include embedded credentials.",
    };
  }

  const rawHost = parsed.hostname.toLowerCase().replace(/\.+$/u, "");
  const hostError = validateHttpsHost(rawHost);

  if (hostError) {
    return { ok: false, reason: hostError };
  }

  return { normalizedUrl: parsed.toString(), ok: true };
};

const resolveAndValidateSafeHttpsUrl = async (
  rawUrl,
  lookupFn = dnsLookup
) => {
  const syntactic = validateSafeHttpsUrl(rawUrl);

  if (!syntactic.ok) {
    return syntactic;
  }

  const parsed = new URL(syntactic.normalizedUrl);
  const rawHost = parsed.hostname.toLowerCase().replace(/\.+$/u, "");
  const unwrappedHost =
    rawHost.startsWith("[") && rawHost.endsWith("]")
      ? rawHost.slice(1, -1)
      : rawHost;

  if (parseIpv4Octets(unwrappedHost) || unwrappedHost.includes(":")) {
    return syntactic;
  }

  let resolvedAddresses;

  try {
    resolvedAddresses = await lookupFn(unwrappedHost, { all: true });
  } catch {
    return {
      ok: false,
      reason: "Unable to resolve API hostname via DNS.",
    };
  }

  if (!Array.isArray(resolvedAddresses) || resolvedAddresses.length === 0) {
    return {
      ok: false,
      reason: "API hostname did not resolve to any IP address.",
    };
  }

  for (const record of resolvedAddresses) {
    if (isBlockedIpAddress(record.address)) {
      return {
        ok: false,
        reason:
          "API hostname resolves to a private, loopback, or restricted IP address.",
      };
    }
  }

  return syntactic;
};

// --- discovery.mjs ---

const EXACT_LOCKFILE_BASENAMES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "pnpm-lock.yml",
  "yarn.lock",
  "cargo.lock",
  "go.mod",
  "requirements.txt",
  "poetry.lock",
]);

const isCandidateSbomFilename = (baseLower) =>
  baseLower.endsWith(".cdx.json") ||
  baseLower.endsWith(".spdx.json") ||
  (baseLower.endsWith(".json") &&
    (baseLower.includes("cyclonedx") ||
      baseLower.includes("spdx") ||
      baseLower.includes("sbom") ||
      baseLower.includes("bom")));

const isCandidateLockfileFilename = (baseLower) =>
  EXACT_LOCKFILE_BASENAMES.has(baseLower) ||
  (baseLower.endsWith(".txt") && baseLower.includes("requirements"));

const looksLikeJsonSbomFile = (absolutePath) => {
  try {
    const text = readFileSync(absolutePath, "utf-8");
    const parsed = JSON.parse(text);

    if (!isPlainRecord(parsed)) {
      return false;
    }

    if (parsed.bomFormat === "CycloneDX") {
      return true;
    }

    if (
      typeof parsed.spdxVersion === "string" &&
      parsed.spdxVersion.startsWith("SPDX-")
    ) {
      return true;
    }

    return false;
  } catch {
    return false;
  }
};

const discoverScanTargets = (
  workspaceRoot,
  rawPath = ".",
  {
    maxFileSizeBytes = MAX_FILE_SIZE_BYTES,
    maxScannedFiles = MAX_SCANNED_FILES,
    maxWalkDepth = MAX_WALK_DEPTH,
    maxWalkEntries = MAX_WALK_ENTRIES,
  } = {}
) => {
  const safeTarget = resolveSafeWorkspacePath(workspaceRoot, rawPath, {
    label: "path",
    mustExist: true,
  });

  const targetStat = statSync(safeTarget.absolutePath);
  const warnings = [];

  if (targetStat.isFile()) {
    if (targetStat.size > maxFileSizeBytes) {
      throw new Error(
        `File "${safeTarget.relativePath}" (${targetStat.size} bytes) exceeds maximum allowed size of ${maxFileSizeBytes} bytes.`
      );
    }

    return {
      files: [
        {
          absolutePath: safeTarget.absolutePath,
          relativePath:
            safeTarget.relativePath || path.basename(safeTarget.absolutePath),
          sizeBytes: targetStat.size,
        },
      ],
      realRoot: safeTarget.realRoot,
      warnings,
    };
  }

  if (!targetStat.isDirectory()) {
    throw new Error(
      `Target path "${rawPath}" is neither a regular file nor a directory.`
    );
  }

  const files = [];
  const visitedRealDirs = new Set();
  const seenRealFiles = new Set();
  let visitedEntries = 0;
  let reachedFileLimit = false;
  let reachedEntryLimit = false;

  const walkDirectory = (dirPath, depth) => {
    if (depth > maxWalkDepth || reachedFileLimit || reachedEntryLimit) {
      return;
    }

    let realDir;

    try {
      realDir = realpathSync(dirPath);
    } catch {
      return;
    }

    if (!isPathInsideRoot(safeTarget.realRoot, realDir)) {
      warnings.push(
        `Skipped directory escaping workspace root: ${toPosixRelativePath(safeTarget.realRoot, dirPath)}`
      );

      return;
    }

    if (visitedRealDirs.has(realDir)) {
      return;
    }

    visitedRealDirs.add(realDir);

    let entries;

    try {
      entries = readdirSync(realDir, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name)
      );
    } catch {
      return;
    }

    for (const entry of entries) {
      visitedEntries += 1;

      if (visitedEntries > maxWalkEntries) {
        reachedEntryLimit = true;
        warnings.push(
          `Directory walk reached maximum entry limit (${maxWalkEntries}); remaining files were skipped.`
        );

        return;
      }

      if (files.length >= maxScannedFiles) {
        reachedFileLimit = true;
        warnings.push(
          `Scan reached maximum file limit (${maxScannedFiles}); remaining files were skipped.`
        );

        return;
      }

      const fullPath = path.join(realDir, entry.name);
      let lstat;

      try {
        lstat = lstatSync(fullPath);
      } catch {
        continue;
      }

      if (lstat.isSymbolicLink()) {
        let resolvedLink;

        try {
          resolvedLink = realpathSync(fullPath);
        } catch {
          continue;
        }

        if (!isPathInsideRoot(safeTarget.realRoot, resolvedLink)) {
          warnings.push(
            `Skipped symlink escaping workspace root: ${toPosixRelativePath(safeTarget.realRoot, fullPath)}`
          );
          continue;
        }
      }

      let resolvedPath;
      let resolvedStat;

      try {
        resolvedPath = realpathSync(fullPath);
        resolvedStat = statSync(resolvedPath);
      } catch {
        continue;
      }

      if (resolvedStat.isDirectory()) {
        if (IGNORED_DIRECTORY_NAMES.has(entry.name)) {
          continue;
        }

        walkDirectory(resolvedPath, depth + 1);
        continue;
      }

      if (!resolvedStat.isFile()) {
        continue;
      }

      const baseLower = entry.name.toLowerCase();
      const isLock = isCandidateLockfileFilename(baseLower);
      const isSbom = !isLock && isCandidateSbomFilename(baseLower);

      if (!isLock && !isSbom) {
        continue;
      }

      if (seenRealFiles.has(resolvedPath)) {
        continue;
      }

      const relPath = toPosixRelativePath(safeTarget.realRoot, resolvedPath);

      if (resolvedStat.size > maxFileSizeBytes) {
        warnings.push(
          `Skipped "${relPath}" (${resolvedStat.size} bytes) because it exceeds the ${Math.round(maxFileSizeBytes / (1024 * 1024))} MB file size limit.`
        );
        continue;
      }

      if (isSbom && !looksLikeJsonSbomFile(resolvedPath)) {
        continue;
      }

      seenRealFiles.add(resolvedPath);
      files.push({
        absolutePath: resolvedPath,
        relativePath: relPath,
        sizeBytes: resolvedStat.size,
      });
    }
  };

  walkDirectory(safeTarget.absolutePath, 0);

  return {
    files,
    realRoot: safeTarget.realRoot,
    warnings,
  };
};

// --- parsers.mjs ---

const MAX_PACKAGE_LOCK_V1_DEPTH = 64;
const MAX_CYCLONEDX_NESTING_DEPTH = 16;

const HEX_RE = /^[0-9a-f]+$/iu;
const GO_MODULE_LINE_RE = /^module\s+(?<mod>\S+)/u;
const GO_REQUIRE_ENTRY_RE = /^(?<mod>[^\s]+)\s+(?<ver>v[^\s/]+)(?<rest>.*)$/u;
const GO_REPLACE_ARROW_RE =
  /^(?<oldMod>[^\s]+)(?:\s+(?<oldVer>v[^\s]+))?\s+=>\s+(?<newTarget>[^\s]+)(?:\s+(?<newVer>v[^\s]+))?$/u;
const PIP_HASH_TOKEN_RE =
  /--hash=(?<alg>sha512|sha384|sha256):(?<hex>[0-9a-f]+)/giu;
const PIP_NAME_RE =
  /^(?<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?<rest>.*)$/u;
const PIP_EXACT_VERSION_RE = /^===?\s*(?<ver>[A-Za-z0-9._+-]+)$/u;
const PIP_HAS_SPECIFIER_RE = /^(?:===?|~=|!=|<=|>=|<|>)/u;
const TOML_STRING_FIELD_RE = /^(?<key>[a-zA-Z0-9_-]+)\s*=\s*"(?<val>[^"]*)"/u;
const PNPM_INLINE_INTEGRITY_RE =
  /integrity:\s*['"]?(?<sri>(?:sha512|sha384|sha256|sha1)-[A-Za-z0-9+/=]+)['"]?/u;
const POETRY_HASH_RE =
  /hash\s*=\s*["'](?<alg>sha512|sha384|sha256|sha1):(?<hex>[0-9a-f]+)["']/giu;
const SPDX_VERSION_RE = /^SPDX-(?<ver>\d+\.\d+(?:\.\d+)?)/iu;

const PNPM_DEP_SECTIONS = new Set([
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
]);

const SPDX_IGNORED_VALUES = new Set(["NOASSERTION", "NONE"]);

const mergeComponentIntoMap = (map, incoming) => {
  const existing = map.get(incoming.bomRef);

  if (!existing) {
    map.set(incoming.bomRef, incoming);

    return;
  }

  if (
    existing.dependencyScope !== "direct" &&
    incoming.dependencyScope === "direct"
  ) {
    existing.dependencyScope = "direct";
  }

  if (existing.hashes.length === 0 && incoming.hashes.length > 0) {
    existing.hashes = incoming.hashes;
  }

  if (existing.licenses.length === 0 && incoming.licenses.length > 0) {
    existing.licenses = incoming.licenses;
  }

  if (!existing.purl && incoming.purl) {
    existing.purl = incoming.purl;
  }

  if (!existing.cpe && incoming.cpe) {
    existing.cpe = incoming.cpe;
  }

  if (!existing.supplier && incoming.supplier) {
    existing.supplier = incoming.supplier;
  }

  if (incoming.sourceFiles) {
    const mergedSources = new Set([
      ...(existing.sourceFiles ?? []),
      ...incoming.sourceFiles,
    ]);
    existing.sourceFiles = [...mergedSources];
  }
};

const applyComponentCap = (
  components,
  dependencies,
  maxComponents = MAX_SCAN_COMPONENTS
) => {
  const totalComponentCount = components.length;

  if (totalComponentCount <= maxComponents) {
    return {
      components,
      dependencies,
      totalComponentCount,
      truncated: false,
      truncatedCount: 0,
    };
  }

  const kept = components.slice(0, maxComponents);
  const keptRefs = new Set(kept.map((component) => component.bomRef));

  const filteredDeps = dependencies
    .filter((edge) => keptRefs.has(edge.ref) || edge.ref.startsWith("root:"))
    .map((edge) => ({
      dependsOn: edge.dependsOn.filter((target) => keptRefs.has(target)),
      ref: edge.ref,
    }));

  return {
    components: kept,
    dependencies: filteredDeps,
    totalComponentCount,
    truncated: true,
    truncatedCount: totalComponentCount - maxComponents,
  };
};

const basenameLower = (filename) => {
  if (!filename) {
    return "";
  }

  const normalized = filename.replaceAll("\\", "/");
  const lastSlash = normalized.lastIndexOf("/");

  return normalized.slice(lastSlash + 1).toLowerCase();
};

const detectFormatFromFilename = (filename) => {
  const base = basenameLower(filename);

  if (!base) {
    return "unknown";
  }

  if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
    return "package-lock";
  }

  if (base === "pnpm-lock.yaml" || base === "pnpm-lock.yml") {
    return "pnpm-lock";
  }

  if (base === "yarn.lock") {
    return "yarn-lock";
  }

  if (base === "cargo.lock") {
    return "cargo-lock";
  }

  if (base === "poetry.lock") {
    return "poetry-lock";
  }

  if (base === "go.mod") {
    return "go-mod";
  }

  if (
    base === "requirements.txt" ||
    (base.endsWith(".txt") && base.includes("requirements"))
  ) {
    return "requirements-txt";
  }

  if (
    base.endsWith(".spdx.json") ||
    (base.endsWith(".json") && base.includes("spdx"))
  ) {
    return "spdx";
  }

  if (
    base.endsWith(".cdx.json") ||
    (base.endsWith(".json") &&
      (base.includes("cyclonedx") ||
        base.includes("sbom") ||
        base.includes("bom")))
  ) {
    return "cyclonedx";
  }

  return "unknown";
};

const looksLikeRequirementsTxt = (lines) => {
  let requirementLineCount = 0;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();

    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }

    if (trimmed.startsWith("-r ") || trimmed.startsWith("--hash=")) {
      requirementLineCount += 1;
      continue;
    }

    const match = trimmed.match(PIP_NAME_RE);
    const rest = match?.groups?.rest;

    if (rest && PIP_HAS_SPECIFIER_RE.test(rest)) {
      requirementLineCount += 1;
    }
  }

  return requirementLineCount > 0;
};

const detectJsonObjectFormat = (trimmed, filename) => {
  if (!trimmed.startsWith("{")) {
    return null;
  }

  try {
    const parsed = JSON.parse(trimmed);

    if (!isPlainRecord(parsed)) {
      return null;
    }

    if (parsed.bomFormat === "CycloneDX") {
      return "cyclonedx";
    }

    if (
      typeof parsed.spdxVersion === "string" &&
      parsed.spdxVersion.toUpperCase().startsWith("SPDX-")
    ) {
      return "spdx";
    }

    if (
      typeof parsed.lockfileVersion === "number" ||
      isPlainRecord(parsed.packages) ||
      isPlainRecord(parsed.dependencies)
    ) {
      return "package-lock";
    }

    return null;
  } catch {
    const byName = detectFormatFromFilename(filename);

    return byName === "cyclonedx" ||
      byName === "spdx" ||
      byName === "package-lock"
      ? byName
      : "unknown";
  }
};

const detectCraInputFormat = (filename, content) => {
  const trimmed = content.trim();

  if (trimmed.length === 0) {
    return "unknown";
  }

  const jsonDetected = detectJsonObjectFormat(trimmed, filename);

  if (jsonDetected !== null) {
    return jsonDetected;
  }

  const fromName = detectFormatFromFilename(filename);

  if (fromName !== "unknown") {
    return fromName;
  }

  const hasPnpmSection =
    trimmed.includes("packages:") ||
    trimmed.includes("importers:") ||
    trimmed.includes("snapshots:") ||
    trimmed.includes("dependencies:");

  if (trimmed.includes("lockfileVersion:") && hasPnpmSection) {
    return "pnpm-lock";
  }

  if (
    trimmed.includes("# yarn lockfile v1") ||
    (trimmed.includes("__metadata:") && trimmed.includes("resolution:"))
  ) {
    return "yarn-lock";
  }

  if (trimmed.includes("[[package]]")) {
    if (
      trimmed.includes("python-versions =") ||
      trimmed.includes("[package.dependencies]") ||
      trimmed.includes("lock-version =")
    ) {
      return "poetry-lock";
    }

    if (trimmed.includes("name =") || trimmed.includes("version =")) {
      return "cargo-lock";
    }
  }

  const lines = trimmed.split(/\r?\n/u).slice(0, 200);

  if (lines.some((line) => GO_MODULE_LINE_RE.test(line.trim()))) {
    return "go-mod";
  }

  return looksLikeRequirementsTxt(lines) ? "requirements-txt" : "unknown";
};

// --- package-lock.json ---

const extractNpmLicenses = (entry) => {
  const result = [];

  if (typeof entry.license === "string" && entry.license.trim().length > 0) {
    result.push(entry.license.trim());
  } else if (isPlainRecord(entry.license)) {
    const licType = readNonEmptyString(entry.license.type);

    if (licType) {
      result.push(licType);
    }
  }

  if (Array.isArray(entry.licenses)) {
    for (const item of entry.licenses) {
      if (typeof item === "string" && item.trim().length > 0) {
        result.push(item.trim());
      } else if (isPlainRecord(item)) {
        const licType = readNonEmptyString(item.type);

        if (licType) {
          result.push(licType);
        }
      }
    }
  }

  return [...new Set(result)];
};

const collectRootDirectNames = (rootEntry) => {
  const directNames = new Set();

  if (!rootEntry) {
    return directNames;
  }

  for (const section of [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
  ]) {
    const map = rootEntry[section];

    if (isPlainRecord(map)) {
      for (const name of Object.keys(map)) {
        directNames.add(name);
      }
    }
  }

  return directNames;
};

const extractPackageNameFromNodeModulesPath = (pkgPath) => {
  const marker = "node_modules/";
  const lastIndex = pkgPath.lastIndexOf(marker);

  if (lastIndex === -1) {
    return undefined;
  }

  const extracted = pkgPath.slice(lastIndex + marker.length).trim();

  return extracted.length > 0 ? extracted : undefined;
};

const isTopLevelNodeModulesPath = (pkgPath) => {
  const firstIndex = pkgPath.indexOf("node_modules/");
  const lastIndex = pkgPath.lastIndexOf("node_modules/");

  return firstIndex === 0 && lastIndex === 0;
};

const collectPackageLockEntryDeps = (rawEntry) => {
  const depNames = [];

  for (const section of ["dependencies", "optionalDependencies"]) {
    const subDeps = rawEntry[section];

    if (isPlainRecord(subDeps)) {
      depNames.push(...Object.keys(subDeps));
    }
  }

  return depNames;
};

const parsePackageLockV2V3 = (doc, packages, filename) => {
  const rootRaw = isPlainRecord(packages[""]) ? packages[""] : undefined;
  const rootName =
    readNonEmptyString(rootRaw?.name) ?? readNonEmptyString(doc.name);
  const rootVersion =
    readNonEmptyString(rootRaw?.version) ?? readNonEmptyString(doc.version);
  const rootBomRef = rootName
    ? `root:npm:${rootName}@${rootVersion ?? "0.0.0"}`
    : undefined;

  const directNames = collectRootDirectNames(rootRaw);
  const componentMap = new Map();
  const refByName = new Map();
  const rawDepNames = new Map();

  for (const [pkgPath, rawEntry] of Object.entries(packages)) {
    if (pkgPath === "" || !isPlainRecord(rawEntry)) {
      continue;
    }

    if (rawEntry.link === true && !readNonEmptyString(rawEntry.version)) {
      continue;
    }

    const name =
      readNonEmptyString(rawEntry.name) ??
      extractPackageNameFromNodeModulesPath(pkgPath);
    const version = readNonEmptyString(rawEntry.version);

    if (!name || !version) {
      continue;
    }

    const purl = buildNpmPurl(name, version);
    const bomRef = purl ?? `npm:${name}@${version}`;
    const topLevel = isTopLevelNodeModulesPath(pkgPath);
    const isDirect =
      topLevel && (directNames.size === 0 || directNames.has(name));

    mergeComponentIntoMap(componentMap, {
      bomRef,
      dependencyScope: isDirect ? "direct" : "transitive",
      ecosystem: "npm",
      hashes: parseSriHashes(rawEntry.integrity),
      isExactVersion: true,
      licenses: extractNpmLicenses(rawEntry),
      name,
      purl,
      sourceFiles: filename ? [filename] : [],
      version,
    });

    if (topLevel || !refByName.has(name)) {
      refByName.set(name, bomRef);
    }

    const depNames = collectPackageLockEntryDeps(rawEntry);

    if (depNames.length > 0) {
      const existingList = rawDepNames.get(bomRef) ?? [];
      rawDepNames.set(bomRef, [...new Set([...existingList, ...depNames])]);
    }
  }

  const components = [...componentMap.values()];

  if (components.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "No packages were found in package-lock.json.",
      },
      ok: false,
    };
  }

  const dependencies = [];

  if (rootBomRef) {
    dependencies.push({
      dependsOn: components
        .filter((component) => component.dependencyScope === "direct")
        .map((component) => component.bomRef),
      ref: rootBomRef,
    });
  }

  for (const [ref, names] of rawDepNames.entries()) {
    const dependsOn = names
      .map((depName) => refByName.get(depName))
      .filter(Boolean);
    dependencies.push({ dependsOn: [...new Set(dependsOn)], ref });
  }

  const capped = applyComponentCap(components, dependencies);
  const rootComponent =
    rootName && rootBomRef
      ? {
          bomRef: rootBomRef,
          name: rootName,
          purl: rootVersion ? buildNpmPurl(rootName, rootVersion) : undefined,
          type: "application",
          version: rootVersion,
        }
      : undefined;

  return {
    data: {
      ...capped,
      detectedFormat: "package-lock",
      ecosystem: "npm",
      filename,
      metadata: {
        authors: [],
        hasCreatorOrSupplier: false,
        hasRootComponent: Boolean(rootComponent),
        hasTimestamp: false,
        rootComponent,
      },
      parseWarnings: [],
    },
    ok: true,
  };
};

const walkPackageLockV1Deps = (
  depsObj,
  depth,
  componentMap,
  refByName,
  rawRequires,
  filename
) => {
  if (depth > MAX_PACKAGE_LOCK_V1_DEPTH) {
    return;
  }

  for (const [name, rawEntry] of Object.entries(depsObj)) {
    if (!isPlainRecord(rawEntry)) {
      continue;
    }

    const version = readNonEmptyString(rawEntry.version);

    if (version) {
      const purl = buildNpmPurl(name, version);
      const bomRef = purl ?? `npm:${name}@${version}`;

      mergeComponentIntoMap(componentMap, {
        bomRef,
        dependencyScope: depth === 0 ? "direct" : "transitive",
        ecosystem: "npm",
        hashes: parseSriHashes(rawEntry.integrity),
        isExactVersion: true,
        licenses: extractNpmLicenses(rawEntry),
        name,
        purl,
        sourceFiles: filename ? [filename] : [],
        version,
      });

      if (depth === 0 || !refByName.has(name)) {
        refByName.set(name, bomRef);
      }

      if (isPlainRecord(rawEntry.requires)) {
        const reqNames = Object.keys(rawEntry.requires);
        const existing = rawRequires.get(bomRef) ?? [];
        rawRequires.set(bomRef, [...new Set([...existing, ...reqNames])]);
      }
    }

    if (isPlainRecord(rawEntry.dependencies)) {
      walkPackageLockV1Deps(
        rawEntry.dependencies,
        depth + 1,
        componentMap,
        refByName,
        rawRequires,
        filename
      );
    }
  }
};

const parsePackageLockJson = (content, filename) => {
  let parsed;

  try {
    parsed = JSON.parse(content);
  } catch {
    return {
      error: {
        code: "malformed_json",
        message: "package-lock.json is not valid JSON.",
      },
      ok: false,
    };
  }

  if (!isPlainRecord(parsed)) {
    return {
      error: {
        code: "invalid_format_structure",
        message: "package-lock.json must contain a JSON object.",
      },
      ok: false,
    };
  }

  if (isPlainRecord(parsed.packages)) {
    return parsePackageLockV2V3(parsed, parsed.packages, filename);
  }

  if (!isPlainRecord(parsed.dependencies)) {
    return {
      error: {
        code: "invalid_format_structure",
        message:
          "package-lock.json is missing both packages and dependencies maps.",
      },
      ok: false,
    };
  }

  const componentMap = new Map();
  const refByName = new Map();
  const rawRequires = new Map();

  walkPackageLockV1Deps(
    parsed.dependencies,
    0,
    componentMap,
    refByName,
    rawRequires,
    filename
  );

  const components = [...componentMap.values()];

  if (components.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "No packages were found in package-lock.json.",
      },
      ok: false,
    };
  }

  const rootName = readNonEmptyString(parsed.name);
  const rootVersion = readNonEmptyString(parsed.version);
  const rootBomRef = rootName
    ? `root:npm:${rootName}@${rootVersion ?? "0.0.0"}`
    : undefined;

  const dependencies = [];

  if (rootBomRef) {
    dependencies.push({
      dependsOn: components
        .filter((component) => component.dependencyScope === "direct")
        .map((component) => component.bomRef),
      ref: rootBomRef,
    });
  }

  for (const [ref, reqNames] of rawRequires.entries()) {
    const dependsOn = reqNames
      .map((depName) => refByName.get(depName))
      .filter(Boolean);
    dependencies.push({ dependsOn: [...new Set(dependsOn)], ref });
  }

  const capped = applyComponentCap(components, dependencies);
  const rootComponent =
    rootName && rootBomRef
      ? {
          bomRef: rootBomRef,
          name: rootName,
          purl: rootVersion ? buildNpmPurl(rootName, rootVersion) : undefined,
          type: "application",
          version: rootVersion,
        }
      : undefined;

  return {
    data: {
      ...capped,
      detectedFormat: "package-lock",
      ecosystem: "npm",
      filename,
      metadata: {
        authors: [],
        hasCreatorOrSupplier: false,
        hasRootComponent: Boolean(rootComponent),
        hasTimestamp: false,
        rootComponent,
      },
      parseWarnings: [],
    },
    ok: true,
  };
};

// --- pnpm-lock.yaml ---

const parsePnpmPackageKey = (rawKey) => {
  let cleaned = stripQuotes(rawKey);

  if (cleaned.startsWith("/")) {
    cleaned = cleaned.slice(1);
  }

  const parenIndex = cleaned.indexOf("(");

  if (parenIndex !== -1) {
    cleaned = cleaned.slice(0, parenIndex);
  }

  const searchStart = cleaned.startsWith("@") ? 1 : 0;
  const atIndex = cleaned.indexOf("@", searchStart);

  if (atIndex > 0 && atIndex < cleaned.length - 1) {
    return {
      name: cleaned.slice(0, atIndex),
      version: cleaned.slice(atIndex + 1),
    };
  }

  const lastSlash = cleaned.lastIndexOf("/");

  if (lastSlash > 0 && lastSlash < cleaned.length - 1) {
    const maybeVersion = cleaned.slice(lastSlash + 1);

    if (/^\d/u.test(maybeVersion)) {
      return {
        name: cleaned.slice(0, lastSlash),
        version: maybeVersion,
      };
    }
  }

  return null;
};

const parsePnpmLockYaml = (content, filename) => {
  const lines = content.split(/\r?\n/u);
  let hasLockfileVersion = false;

  const state = {
    currentDepName: null,
    currentPackageRef: null,
    currentSubSection: null,
    directDepNames: new Set(),
    directPackageRefs: new Set(),
    inResolution: false,
    packageDeps: new Map(),
    packages: new Map(),
    refByName: new Map(),
    topSection: "",
  };

  const registerPnpmPackage = (rawKey) => {
    const parsed = parsePnpmPackageKey(rawKey);

    if (!parsed) {
      return null;
    }

    const purl = buildNpmPurl(parsed.name, parsed.version);
    const bomRef = purl ?? `npm:${parsed.name}@${parsed.version}`;

    mergeComponentIntoMap(state.packages, {
      bomRef,
      dependencyScope: "transitive",
      ecosystem: "npm",
      hashes: [],
      isExactVersion: true,
      licenses: [],
      name: parsed.name,
      purl,
      sourceFiles: filename ? [filename] : [],
      version: parsed.version,
    });

    if (!state.refByName.has(parsed.name)) {
      state.refByName.set(parsed.name, bomRef);
    }

    return bomRef;
  };

  const attachIntegrity = (rawSri) => {
    if (!state.currentPackageRef) {
      return;
    }

    const component = state.packages.get(state.currentPackageRef);

    if (component && component.hashes.length === 0) {
      component.hashes = parseSriHashes(rawSri);
    }
  };

  for (const line of lines) {
    const trimmed = line.trim();

    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }

    const indent = line.length - line.trimStart().length;

    if (indent === 0) {
      if (trimmed.startsWith("lockfileVersion:")) {
        hasLockfileVersion = true;
      }

      state.topSection = trimmed.endsWith(":")
        ? stripQuotes(trimmed.slice(0, -1))
        : "";
      state.currentSubSection = null;
      state.currentDepName = null;
      state.currentPackageRef = null;
      state.inResolution = false;
      continue;
    }

    if (state.topSection === "importers") {
      if (indent === 4 && trimmed.endsWith(":")) {
        const section = stripQuotes(trimmed.slice(0, -1));
        state.currentSubSection = PNPM_DEP_SECTIONS.has(section)
          ? section
          : null;
        state.currentDepName = null;
      } else if (state.currentSubSection) {
        if (indent === 6 && trimmed.endsWith(":")) {
          const depName = stripQuotes(trimmed.slice(0, -1));
          state.directDepNames.add(depName);
          state.currentDepName = depName;
        } else if (
          indent === 8 &&
          state.currentDepName &&
          trimmed.startsWith("version:")
        ) {
          const rawVersion = stripQuotes(trimmed.slice("version:".length));
          const parenIdx = rawVersion.indexOf("(");
          const cleanVer =
            parenIdx === -1 ? rawVersion : rawVersion.slice(0, parenIdx);

          if (
            cleanVer.length > 0 &&
            !cleanVer.startsWith("link:") &&
            !cleanVer.startsWith("workspace:")
          ) {
            const purl = buildNpmPurl(state.currentDepName, cleanVer);

            if (purl) {
              state.directPackageRefs.add(purl);
            }
          }
        }
      }
    } else if (PNPM_DEP_SECTIONS.has(state.topSection)) {
      if (indent === 2 && trimmed.endsWith(":")) {
        const depName = stripQuotes(trimmed.slice(0, -1));
        state.directDepNames.add(depName);
        state.currentDepName = depName;
      } else if (
        indent === 4 &&
        state.currentDepName &&
        trimmed.startsWith("version:")
      ) {
        const rawVersion = stripQuotes(trimmed.slice("version:".length));
        const parenIdx = rawVersion.indexOf("(");
        const cleanVer =
          parenIdx === -1 ? rawVersion : rawVersion.slice(0, parenIdx);

        if (
          cleanVer.length > 0 &&
          !cleanVer.startsWith("link:") &&
          !cleanVer.startsWith("workspace:")
        ) {
          const purl = buildNpmPurl(state.currentDepName, cleanVer);

          if (purl) {
            state.directPackageRefs.add(purl);
          }
        }
      }
    } else if (
      state.topSection === "packages" ||
      state.topSection === "snapshots"
    ) {
      if (indent === 2 && trimmed.endsWith(":")) {
        state.currentPackageRef = registerPnpmPackage(trimmed.slice(0, -1));
        state.currentSubSection = null;
        state.inResolution = false;
      } else if (state.currentPackageRef) {
        if (indent === 4) {
          state.inResolution = false;
          state.currentSubSection = null;

          if (trimmed.startsWith("resolution:")) {
            const inlineMatch = trimmed.match(PNPM_INLINE_INTEGRITY_RE);

            if (inlineMatch?.groups?.sri) {
              attachIntegrity(inlineMatch.groups.sri);
            } else {
              state.inResolution = true;
            }
          } else if (
            trimmed === "dependencies:" ||
            trimmed === "optionalDependencies:"
          ) {
            state.currentSubSection = trimmed.slice(0, -1);
          }
        } else if (
          indent === 6 &&
          state.inResolution &&
          trimmed.startsWith("integrity:")
        ) {
          attachIntegrity(stripQuotes(trimmed.slice("integrity:".length)));
        } else if (indent === 6 && state.currentSubSection) {
          const colonIdx = trimmed.indexOf(":");

          if (colonIdx > 0) {
            const depName = stripQuotes(trimmed.slice(0, colonIdx));
            const existing =
              state.packageDeps.get(state.currentPackageRef) ?? new Set();
            existing.add(depName);
            state.packageDeps.set(state.currentPackageRef, existing);
          }
        }
      }
    }
  }

  if (!hasLockfileVersion && state.packages.size === 0) {
    return {
      error: {
        code: "invalid_format_structure",
        message: "pnpm-lock.yaml does not contain a valid lockfile structure.",
      },
      ok: false,
    };
  }

  const components = [...state.packages.values()];

  if (components.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "No packages were found in pnpm-lock.yaml.",
      },
      ok: false,
    };
  }

  for (const component of components) {
    const isDirect =
      state.directPackageRefs.has(component.bomRef) ||
      (state.directPackageRefs.size === 0 &&
        state.directDepNames.has(component.name));

    if (isDirect) {
      component.dependencyScope = "direct";
    }
  }

  const dependencies = [];

  for (const [ref, depNames] of state.packageDeps.entries()) {
    const dependsOn = [...depNames]
      .map((depName) => state.refByName.get(depName))
      .filter(Boolean);
    dependencies.push({ dependsOn: [...new Set(dependsOn)], ref });
  }

  const capped = applyComponentCap(components, dependencies);

  return {
    data: {
      ...capped,
      detectedFormat: "pnpm-lock",
      ecosystem: "npm",
      filename,
      metadata: {
        authors: [],
        hasCreatorOrSupplier: false,
        hasRootComponent: false,
        hasTimestamp: false,
      },
      parseWarnings: [],
    },
    ok: true,
  };
};

// --- yarn.lock (Classic v1 & Berry v2/v3/v4) ---

const extractYarnPackageName = (descriptor) => {
  const cleaned = stripQuotes(descriptor);

  if (!cleaned || cleaned === "__metadata") {
    return null;
  }

  const searchStart = cleaned.startsWith("@") ? 1 : 0;
  const atIndex = cleaned.indexOf("@", searchStart);

  if (atIndex <= 0) {
    return null;
  }

  return cleaned.slice(0, atIndex).trim() || null;
};

const extractFirstYarnDescriptor = (headerLine) => {
  const withoutColon = headerLine.endsWith(":")
    ? headerLine.slice(0, -1).trim()
    : headerLine.trim();

  let inQuote = null;

  for (let i = 0; i < withoutColon.length; i += 1) {
    const ch = withoutColon[i];

    if (inQuote) {
      if (ch === inQuote) {
        inQuote = null;
      }
    } else if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === ",") {
      return withoutColon.slice(0, i).trim();
    }
  }

  return withoutColon;
};

const parseYarnChecksumHash = (rawChecksum) => {
  const cleaned = stripQuotes(rawChecksum);
  const slashIdx = cleaned.lastIndexOf("/");
  const digest = slashIdx === -1 ? cleaned : cleaned.slice(slashIdx + 1);

  if (!HEX_RE.test(digest)) {
    return [];
  }

  if (digest.length === 128) {
    return [{ alg: "SHA-512", content: digest.toLowerCase() }];
  }

  if (digest.length === 64) {
    return [{ alg: "SHA-256", content: digest.toLowerCase() }];
  }

  return [];
};

const parseYarnLock = (content, filename) => {
  const lines = content.split(/\r?\n/u);
  const entries = [];
  let current = null;
  let inDeps = false;

  for (const line of lines) {
    const trimmed = line.trim();

    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }

    const indent = line.length - line.trimStart().length;

    if (indent === 0 && trimmed.endsWith(":")) {
      const firstDesc = extractFirstYarnDescriptor(trimmed);

      if (stripQuotes(firstDesc) === "__metadata") {
        current = null;
        inDeps = false;
        continue;
      }

      current = {
        dependencies: [],
        hashes: [],
        isWorkspace: false,
        name: extractYarnPackageName(firstDesc),
        version: "",
      };
      entries.push(current);
      inDeps = false;
      continue;
    }

    if (!current) {
      continue;
    }

    if (indent === 2) {
      inDeps = false;

      if (trimmed === "dependencies:" || trimmed === "optionalDependencies:") {
        inDeps = true;
        continue;
      }

      if (trimmed.startsWith("version:")) {
        current.version = stripQuotes(trimmed.slice("version:".length));
      } else if (trimmed.startsWith("version ")) {
        current.version = stripQuotes(trimmed.slice("version ".length));
      } else if (trimmed.startsWith("resolution:")) {
        const resolution = stripQuotes(trimmed.slice("resolution:".length));

        if (resolution.includes("@workspace:")) {
          current.isWorkspace = true;
        }

        const resolvedName = extractYarnPackageName(resolution);

        if (resolvedName) {
          current.name = resolvedName;
        }
      } else if (trimmed.startsWith("integrity ")) {
        current.hashes = parseSriHashes(trimmed.slice("integrity ".length));
      } else if (trimmed.startsWith("integrity:")) {
        current.hashes = parseSriHashes(trimmed.slice("integrity:".length));
      } else if (trimmed.startsWith("checksum:")) {
        current.hashes = parseYarnChecksumHash(
          trimmed.slice("checksum:".length)
        );
      } else if (trimmed === "linkType: soft") {
        current.isWorkspace = true;
      }

      continue;
    }

    if (indent >= 4 && inDeps) {
      const colonIdx = trimmed.indexOf(":");
      let depName = "";

      if (colonIdx > 0) {
        depName = stripQuotes(trimmed.slice(0, colonIdx));
      } else {
        const spaceIdx = trimmed.indexOf(" ");

        if (spaceIdx > 0) {
          depName = stripQuotes(trimmed.slice(0, spaceIdx));
        }
      }

      if (depName) {
        current.dependencies.push(depName);
      }
    }
  }

  const workspaceEntries = entries.filter((entry) => entry.isWorkspace);
  const directDepNames = new Set();

  for (const ws of workspaceEntries) {
    for (const depName of ws.dependencies) {
      directDepNames.add(depName);
    }
  }

  const externalEntries = entries.filter(
    (entry) => !entry.isWorkspace && entry.name && entry.version
  );

  if (externalEntries.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "No packages were found in yarn.lock.",
      },
      ok: false,
    };
  }

  const componentMap = new Map();
  const refByName = new Map();
  const rawDeps = new Map();

  for (const entry of externalEntries) {
    const purl = buildNpmPurl(entry.name, entry.version);
    const bomRef = purl ?? `npm:${entry.name}@${entry.version}`;
    const scope =
      directDepNames.size > 0
        ? directDepNames.has(entry.name)
          ? "direct"
          : "transitive"
        : "unknown";

    mergeComponentIntoMap(componentMap, {
      bomRef,
      dependencyScope: scope,
      ecosystem: "npm",
      hashes: entry.hashes,
      isExactVersion: true,
      licenses: [],
      name: entry.name,
      purl,
      sourceFiles: filename ? [filename] : [],
      version: entry.version,
    });

    if (!refByName.has(entry.name)) {
      refByName.set(entry.name, bomRef);
    }

    if (entry.dependencies.length > 0) {
      const prev = rawDeps.get(bomRef) ?? [];
      rawDeps.set(bomRef, [...new Set([...prev, ...entry.dependencies])]);
    }
  }

  const dependencies = [];

  for (const [ref, depNames] of rawDeps.entries()) {
    const dependsOn = depNames
      .map((depName) => refByName.get(depName))
      .filter(Boolean);
    dependencies.push({ dependsOn: [...new Set(dependsOn)], ref });
  }

  const components = [...componentMap.values()];
  const capped = applyComponentCap(components, dependencies);
  const primaryWorkspace = workspaceEntries[0];
  const rootComponent = primaryWorkspace?.name
    ? {
        bomRef: `root:npm:${primaryWorkspace.name}@${primaryWorkspace.version || "0.0.0"}`,
        name: primaryWorkspace.name,
        type: "application",
        version: primaryWorkspace.version || undefined,
      }
    : undefined;

  return {
    data: {
      ...capped,
      detectedFormat: "yarn-lock",
      ecosystem: "npm",
      filename,
      metadata: {
        authors: [],
        hasCreatorOrSupplier: false,
        hasRootComponent: Boolean(rootComponent),
        hasTimestamp: false,
        rootComponent,
      },
      parseWarnings: [],
    },
    ok: true,
  };
};

// --- Cargo.lock ---

const extractQuotedStrings = (text) => {
  const results = [];
  let cursor = 0;

  while (cursor < text.length) {
    const start = text.indexOf('"', cursor);

    if (start === -1) {
      break;
    }

    const end = text.indexOf('"', start + 1);

    if (end === -1) {
      break;
    }

    const value = text.slice(start + 1, end).trim();

    if (value.length > 0) {
      results.push(value);
    }

    cursor = end + 1;
  }

  return results;
};

const parseCargoLock = (content, filename) => {
  const lines = content.split(/\r?\n/u);
  const rawPackages = [];
  let current = null;
  let inDepsArray = false;

  for (const line of lines) {
    const trimmed = line.trim();

    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }

    if (trimmed === "[[package]]") {
      current = { dependencies: [] };
      rawPackages.push(current);
      inDepsArray = false;
      continue;
    }

    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      current = null;
      inDepsArray = false;
      continue;
    }

    if (!current) {
      continue;
    }

    if (inDepsArray) {
      current.dependencies.push(...extractQuotedStrings(trimmed));

      if (trimmed.includes("]")) {
        inDepsArray = false;
      }

      continue;
    }

    if (trimmed.startsWith("dependencies") && trimmed.includes("[")) {
      current.dependencies.push(...extractQuotedStrings(trimmed));

      if (!trimmed.includes("]")) {
        inDepsArray = true;
      }

      continue;
    }

    const fieldMatch = trimmed.match(TOML_STRING_FIELD_RE);

    if (fieldMatch?.groups) {
      const { key, val } = fieldMatch.groups;

      if (key === "name") {
        current.name = val;
      } else if (key === "version") {
        current.version = val;
      } else if (key === "source") {
        current.source = val;
      } else if (key === "checksum") {
        current.checksum = val;
      }
    }
  }

  const validPackages = rawPackages.filter((pkg) => pkg.name && pkg.version);

  if (validPackages.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "No [[package]] entries were found in Cargo.lock.",
      },
      ok: false,
    };
  }

  const rootPackages = validPackages.filter((pkg) => !pkg.source);
  const externalPackages = validPackages.filter((pkg) => Boolean(pkg.source));
  const targetPackages =
    externalPackages.length > 0 ? externalPackages : validPackages;

  const directDepSpecs = new Set();

  for (const rootPkg of rootPackages) {
    for (const depSpec of rootPkg.dependencies) {
      const [depName] = depSpec.split(/\s+/u);

      if (depName) {
        directDepSpecs.add(depName);
      }
    }
  }

  const refByNameVersion = new Map();
  const refByName = new Map();
  const componentMap = new Map();

  for (const pkg of targetPackages) {
    const purl = buildCargoPurl(pkg.name, pkg.version);
    const bomRef = purl ?? `cargo:${pkg.name}@${pkg.version}`;
    const hashes =
      pkg.checksum && HEX_RE.test(pkg.checksum)
        ? [{ alg: "SHA-256", content: pkg.checksum.toLowerCase() }]
        : [];

    let scope = "unknown";

    if (rootPackages.length > 0) {
      scope = directDepSpecs.has(pkg.name) ? "direct" : "transitive";
    }

    mergeComponentIntoMap(componentMap, {
      bomRef,
      dependencyScope: scope,
      ecosystem: "cargo",
      hashes,
      isExactVersion: true,
      licenses: [],
      name: pkg.name,
      purl,
      sourceFiles: filename ? [filename] : [],
      version: pkg.version,
    });

    refByNameVersion.set(`${pkg.name} ${pkg.version}`, bomRef);

    if (!refByName.has(pkg.name)) {
      refByName.set(pkg.name, bomRef);
    }
  }

  const resolveCargoDep = (spec) => {
    const parts = spec.trim().split(/\s+/u);

    if (parts.length >= 2) {
      const exact = refByNameVersion.get(`${parts[0]} ${parts[1]}`);

      if (exact) {
        return exact;
      }
    }

    return parts[0] ? refByName.get(parts[0]) : undefined;
  };

  const dependencies = [];
  const [primaryRoot] = rootPackages;
  const rootBomRef = primaryRoot
    ? `root:cargo:${primaryRoot.name}@${primaryRoot.version}`
    : undefined;

  if (primaryRoot && rootBomRef) {
    const rootTargets = primaryRoot.dependencies
      .map(resolveCargoDep)
      .filter(Boolean);
    dependencies.push({
      dependsOn: [...new Set(rootTargets)],
      ref: rootBomRef,
    });
  }

  for (const pkg of targetPackages) {
    if (pkg.dependencies.length === 0) {
      continue;
    }

    const ref = refByNameVersion.get(`${pkg.name} ${pkg.version}`);

    if (!ref) {
      continue;
    }

    const dependsOn = pkg.dependencies.map(resolveCargoDep).filter(Boolean);
    dependencies.push({ dependsOn: [...new Set(dependsOn)], ref });
  }

  const components = [...componentMap.values()];
  const capped = applyComponentCap(components, dependencies);
  const rootComponent =
    primaryRoot && rootBomRef
      ? {
          bomRef: rootBomRef,
          name: primaryRoot.name,
          purl: buildCargoPurl(primaryRoot.name, primaryRoot.version),
          type: "application",
          version: primaryRoot.version,
        }
      : undefined;

  return {
    data: {
      ...capped,
      detectedFormat: "cargo-lock",
      ecosystem: "cargo",
      filename,
      metadata: {
        authors: [],
        hasCreatorOrSupplier: false,
        hasRootComponent: Boolean(rootComponent),
        hasTimestamp: false,
        rootComponent,
      },
      parseWarnings: [],
    },
    ok: true,
  };
};

// --- go.mod ---

const parseGoMod = (content, filename) => {
  const lines = content.split(/\r?\n/u);
  let modulePath;
  let blockKind = null;
  const requires = [];
  const replaces = [];

  const parseReq = (line) => {
    const match = line.match(GO_REQUIRE_ENTRY_RE);

    if (match?.groups?.mod && match.groups.ver) {
      requires.push({
        indirect: (match.groups.rest ?? "").includes("indirect"),
        mod: stripQuotes(match.groups.mod),
        ver: match.groups.ver,
      });
    }
  };

  const parseRep = (line) => {
    const match = line.match(GO_REPLACE_ARROW_RE);

    if (match?.groups?.newTarget && match.groups.oldMod) {
      replaces.push({
        newTarget: stripQuotes(match.groups.newTarget),
        newVer: match.groups.newVer,
        oldMod: stripQuotes(match.groups.oldMod),
        oldVer: match.groups.oldVer,
      });
    }
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();

    if (trimmed.length === 0 || trimmed.startsWith("//")) {
      continue;
    }

    if (blockKind) {
      if (trimmed === ")") {
        blockKind = null;
      } else if (blockKind === "require") {
        parseReq(trimmed);
      } else {
        parseRep(trimmed);
      }

      continue;
    }

    const modMatch = trimmed.match(GO_MODULE_LINE_RE);

    if (modMatch?.groups?.mod) {
      modulePath = stripQuotes(modMatch.groups.mod);
    } else if (trimmed.startsWith("require (") || trimmed === "require(") {
      blockKind = "require";
    } else if (trimmed.startsWith("replace (") || trimmed === "replace(") {
      blockKind = "replace";
    } else if (trimmed.startsWith("require ")) {
      parseReq(trimmed.slice("require ".length).trim());
    } else if (trimmed.startsWith("replace ")) {
      parseRep(trimmed.slice("replace ".length).trim());
    }
  }

  if (!modulePath && requires.length === 0) {
    return {
      error: {
        code: "invalid_format_structure",
        message:
          "go.mod is missing both a module directive and require entries.",
      },
      ok: false,
    };
  }

  if (requires.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "No required modules were found in go.mod.",
      },
      ok: false,
    };
  }

  const parseWarnings = [];
  const componentMap = new Map();

  for (const req of requires) {
    const matchedReplace = replaces.find(
      (rep) => rep.oldMod === req.mod && (!rep.oldVer || rep.oldVer === req.ver)
    );

    let effectiveMod = req.mod;
    let effectiveVer = req.ver;

    if (matchedReplace) {
      if (
        matchedReplace.newTarget.startsWith(".") ||
        matchedReplace.newTarget.startsWith("/")
      ) {
        parseWarnings.push(
          `Local replace directive detected for ${req.mod} -> ${matchedReplace.newTarget}.`
        );
      } else if (matchedReplace.newVer) {
        effectiveMod = matchedReplace.newTarget;
        effectiveVer = matchedReplace.newVer;
      }
    }

    const purl = buildGoPurl(effectiveMod, effectiveVer);
    const bomRef = purl ?? `golang:${effectiveMod}@${effectiveVer}`;

    mergeComponentIntoMap(componentMap, {
      bomRef,
      dependencyScope: req.indirect ? "transitive" : "direct",
      ecosystem: "golang",
      hashes: [],
      isExactVersion: true,
      licenses: [],
      name: effectiveMod,
      purl,
      sourceFiles: filename ? [filename] : [],
      version: effectiveVer,
    });
  }

  const components = [...componentMap.values()];
  const rootBomRef = modulePath ? `root:golang:${modulePath}` : undefined;
  const dependencies = [];

  if (rootBomRef) {
    dependencies.push({
      dependsOn: components
        .filter((component) => component.dependencyScope === "direct")
        .map((component) => component.bomRef),
      ref: rootBomRef,
    });
  }

  const capped = applyComponentCap(components, dependencies);
  const rootComponent =
    modulePath && rootBomRef
      ? {
          bomRef: rootBomRef,
          name: modulePath,
          type: "application",
        }
      : undefined;

  return {
    data: {
      ...capped,
      detectedFormat: "go-mod",
      ecosystem: "golang",
      filename,
      metadata: {
        authors: [],
        hasCreatorOrSupplier: false,
        hasRootComponent: Boolean(rootComponent),
        hasTimestamp: false,
        rootComponent,
      },
      parseWarnings,
    },
    ok: true,
  };
};

// --- requirements.txt ---

const joinContinuationLines = (content) => {
  const rawLines = content.split(/\r?\n/u);
  const logicalLines = [];
  let buffer = "";

  for (const rawLine of rawLines) {
    const trimmedRight = rawLine.trimEnd();

    if (trimmedRight.endsWith("\\")) {
      buffer += `${trimmedRight.slice(0, -1)} `;
      continue;
    }

    logicalLines.push(`${buffer}${rawLine}`);
    buffer = "";
  }

  if (buffer.trim().length > 0) {
    logicalLines.push(buffer);
  }

  return logicalLines;
};

const parseRequirementsTxt = (content, filename) => {
  const logicalLines = joinContinuationLines(content);
  const componentMap = new Map();
  const parseWarnings = [];

  for (const rawLine of logicalLines) {
    const trimmed = rawLine.trim();

    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }

    const hashIdx = trimmed.indexOf(" #");
    const uncommented =
      hashIdx === -1 ? trimmed : trimmed.slice(0, hashIdx).trim();

    if (uncommented.length === 0) {
      continue;
    }

    if (uncommented.startsWith("-")) {
      if (
        uncommented.startsWith("-r") ||
        uncommented.startsWith("--requirement") ||
        uncommented.startsWith("-c") ||
        uncommented.startsWith("--constraint")
      ) {
        parseWarnings.push(
          `External requirements reference skipped in stateless scan: ${uncommented.slice(0, 80)}`
        );
      } else if (
        uncommented.startsWith("-e") ||
        uncommented.startsWith("--editable")
      ) {
        parseWarnings.push(
          `Editable requirement cannot be pinned deterministically: ${uncommented.slice(0, 80)}`
        );
      }

      continue;
    }

    const hashes = [];
    const cleaned = uncommented
      .replaceAll(PIP_HASH_TOKEN_RE, (_full, alg, hex) => {
        const normalized = normalizeHashAlg(alg);

        if (normalized) {
          hashes.push({ alg: normalized, content: hex.toLowerCase() });
        }

        return "";
      })
      .trim();

    const semiIdx = cleaned.indexOf(";");
    const withoutMarker = (
      semiIdx === -1 ? cleaned : cleaned.slice(0, semiIdx)
    ).trim();

    if (
      withoutMarker.length === 0 ||
      withoutMarker.startsWith("http://") ||
      withoutMarker.startsWith("https://") ||
      withoutMarker.startsWith("git+")
    ) {
      parseWarnings.push(
        `Direct URL requirement skipped: ${withoutMarker.slice(0, 80)}`
      );
      continue;
    }

    const match = withoutMarker.match(PIP_NAME_RE);
    const rawName = match?.groups?.name;

    if (!rawName) {
      continue;
    }

    const normalizedName = normalizePypiName(rawName);
    const rest = (match.groups?.rest ?? "").trim();
    const exactVer = rest.match(PIP_EXACT_VERSION_RE)?.groups?.ver;
    const isExact = Boolean(exactVer && !exactVer.includes("*"));
    const version = isExact && exactVer ? exactVer : "";
    const purl = isExact ? buildPypiPurl(normalizedName, version) : undefined;
    const bomRef = purl ?? `pypi:${normalizedName}@${rest || "unpinned"}`;

    mergeComponentIntoMap(componentMap, {
      bomRef,
      dependencyScope: "unknown",
      ecosystem: "pypi",
      hashes,
      isExactVersion: isExact,
      licenses: [],
      name: normalizedName,
      purl,
      sourceFiles: filename ? [filename] : [],
      version,
      versionConstraint: isExact ? undefined : rest || "*",
    });
  }

  const components = [...componentMap.values()];

  if (components.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message:
          "No Python package requirements were found in requirements.txt.",
      },
      ok: false,
    };
  }

  const capped = applyComponentCap(components, []);

  return {
    data: {
      ...capped,
      detectedFormat: "requirements-txt",
      ecosystem: "pypi",
      filename,
      metadata: {
        authors: [],
        hasCreatorOrSupplier: false,
        hasRootComponent: false,
        hasTimestamp: false,
      },
      parseWarnings,
    },
    ok: true,
  };
};

// --- poetry.lock ---

const extractPoetryHashesFromLine = (line) => {
  const found = [];

  for (const match of line.matchAll(POETRY_HASH_RE)) {
    const alg = normalizeHashAlg(match.groups?.alg);
    const hex = match.groups?.hex;

    if (alg && hex) {
      found.push({ alg, content: hex.toLowerCase() });
    }
  }

  return found;
};

const parsePoetryLock = (content, filename) => {
  const lines = content.split(/\r?\n/u);
  const rawPackages = [];
  const legacyFileHashes = new Map();
  let current = null;
  let section = "";
  let currentLegacyPkg = null;

  for (const line of lines) {
    const trimmed = line.trim();

    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }

    if (trimmed === "[[package]]") {
      current = { dependencies: [], hashes: [], name: "", version: "" };
      rawPackages.push(current);
      section = "package";
      currentLegacyPkg = null;
      continue;
    }

    if (trimmed === "[package.dependencies]") {
      section = "package.dependencies";
      continue;
    }

    if (trimmed === "[metadata.files]") {
      current = null;
      section = "metadata.files";
      currentLegacyPkg = null;
      continue;
    }

    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      if (!trimmed.startsWith("[package.")) {
        current = null;
      }

      section = trimmed;
      currentLegacyPkg = null;
      continue;
    }

    if (section === "package" && current) {
      const fieldMatch = trimmed.match(TOML_STRING_FIELD_RE);

      if (fieldMatch?.groups) {
        if (fieldMatch.groups.key === "name") {
          current.name = fieldMatch.groups.val;
        } else if (fieldMatch.groups.key === "version") {
          current.version = fieldMatch.groups.val;
        }
      }

      const inlineHashes = extractPoetryHashesFromLine(trimmed);

      if (inlineHashes.length > 0) {
        current.hashes.push(...inlineHashes);
      }

      continue;
    }

    if (section === "package.dependencies" && current) {
      const eqIdx = trimmed.indexOf("=");

      if (eqIdx > 0) {
        const depName = normalizePypiName(stripQuotes(trimmed.slice(0, eqIdx)));

        if (depName) {
          current.dependencies.push(depName);
        }
      }

      continue;
    }

    if (section === "metadata.files") {
      const eqIdx = trimmed.indexOf("=");

      if (eqIdx > 0 && !trimmed.startsWith("{")) {
        currentLegacyPkg = normalizePypiName(
          stripQuotes(trimmed.slice(0, eqIdx))
        );
      }

      if (currentLegacyPkg) {
        const found = extractPoetryHashesFromLine(trimmed);

        if (found.length > 0) {
          const prev = legacyFileHashes.get(currentLegacyPkg) ?? [];
          legacyFileHashes.set(currentLegacyPkg, [...prev, ...found]);
        }
      }
    }
  }

  const validPackages = rawPackages.filter((pkg) => pkg.name && pkg.version);

  if (validPackages.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "No [[package]] entries were found in poetry.lock.",
      },
      ok: false,
    };
  }

  const componentMap = new Map();
  const refByName = new Map();

  for (const pkg of validPackages) {
    const normalizedName = normalizePypiName(pkg.name);
    const purl = buildPypiPurl(normalizedName, pkg.version);
    const bomRef = purl ?? `pypi:${normalizedName}@${pkg.version}`;
    const mergedHashes =
      pkg.hashes.length > 0
        ? pkg.hashes
        : (legacyFileHashes.get(normalizedName) ?? []);

    mergeComponentIntoMap(componentMap, {
      bomRef,
      dependencyScope: "unknown",
      ecosystem: "pypi",
      hashes: mergedHashes.slice(0, 2),
      isExactVersion: true,
      licenses: [],
      name: normalizedName,
      purl,
      sourceFiles: filename ? [filename] : [],
      version: pkg.version,
    });

    if (!refByName.has(normalizedName)) {
      refByName.set(normalizedName, bomRef);
    }
  }

  const dependencies = [];
  const referencedTargets = new Set();

  for (const pkg of validPackages) {
    const normalizedName = normalizePypiName(pkg.name);
    const ref = refByName.get(normalizedName);

    if (!ref || pkg.dependencies.length === 0) {
      continue;
    }

    const dependsOn = pkg.dependencies
      .map((dep) => refByName.get(dep))
      .filter(Boolean);

    for (const target of dependsOn) {
      referencedTargets.add(target);
    }

    dependencies.push({ dependsOn: [...new Set(dependsOn)], ref });
  }

  const components = [...componentMap.values()];

  if (dependencies.length > 0) {
    for (const component of components) {
      component.dependencyScope = referencedTargets.has(component.bomRef)
        ? "transitive"
        : "direct";
    }
  }

  const capped = applyComponentCap(components, dependencies);

  return {
    data: {
      ...capped,
      detectedFormat: "poetry-lock",
      ecosystem: "pypi",
      filename,
      metadata: {
        authors: [],
        hasCreatorOrSupplier: false,
        hasRootComponent: false,
        hasTimestamp: false,
      },
      parseWarnings: [],
    },
    ok: true,
  };
};

// --- CycloneDX JSON (1.4 / 1.5 / 1.6) ---

const extractCycloneDxHashes = (rawHashes) => {
  if (!Array.isArray(rawHashes)) {
    return [];
  }

  const hashes = [];

  for (const item of rawHashes) {
    if (!isPlainRecord(item)) {
      continue;
    }

    const algRaw = readNonEmptyString(item.alg);
    const contentRaw = readNonEmptyString(item.content);

    if (!algRaw || !contentRaw) {
      continue;
    }

    const alg = normalizeHashAlg(algRaw);

    if (alg) {
      hashes.push({ alg, content: contentRaw.toLowerCase() });
    }
  }

  return hashes;
};

const extractCycloneDxLicenses = (rawLicenses) => {
  if (!Array.isArray(rawLicenses)) {
    return [];
  }

  const licenses = [];

  for (const entry of rawLicenses) {
    if (!isPlainRecord(entry)) {
      continue;
    }

    const expression = readNonEmptyString(entry.expression);

    if (expression) {
      licenses.push(expression);
      continue;
    }

    if (isPlainRecord(entry.license)) {
      const id =
        readNonEmptyString(entry.license.id) ??
        readNonEmptyString(entry.license.name);

      if (id) {
        licenses.push(id);
      }
    }
  }

  return [...new Set(licenses)];
};

const collectCycloneDxComponents = (
  rawComponents,
  depth,
  componentMap,
  filename
) => {
  if (!Array.isArray(rawComponents) || depth > MAX_CYCLONEDX_NESTING_DEPTH) {
    return;
  }

  for (const raw of rawComponents) {
    if (!isPlainRecord(raw)) {
      continue;
    }

    const name = readNonEmptyString(raw.name);

    if (!name) {
      continue;
    }

    const group = readNonEmptyString(raw.group);
    const fullName = group && !name.includes("/") ? `${group}/${name}` : name;
    const version = readNonEmptyString(raw.version) ?? "";
    const purl = readNonEmptyString(raw.purl);
    const cpe = readNonEmptyString(raw.cpe);
    const bomRef =
      readNonEmptyString(raw["bom-ref"]) ??
      purl ??
      `cdx:${fullName}@${version || "unknown"}`;
    const supplier = isPlainRecord(raw.supplier)
      ? readNonEmptyString(raw.supplier.name)
      : undefined;

    mergeComponentIntoMap(componentMap, {
      bomRef,
      cpe,
      dependencyScope: "unknown",
      ecosystem: inferEcosystemFromPurl(purl),
      hashes: extractCycloneDxHashes(raw.hashes),
      isExactVersion: version.length > 0,
      licenses: extractCycloneDxLicenses(raw.licenses),
      name: fullName,
      purl,
      sourceFiles: filename ? [filename] : [],
      supplier,
      version,
    });

    if (Array.isArray(raw.components)) {
      collectCycloneDxComponents(
        raw.components,
        depth + 1,
        componentMap,
        filename
      );
    }
  }
};

const resolvePrimaryEcosystem = (components) => {
  const ecosystemCounts = new Map();

  for (const component of components) {
    ecosystemCounts.set(
      component.ecosystem,
      (ecosystemCounts.get(component.ecosystem) ?? 0) + 1
    );
  }

  let primaryEcosystem = "generic";
  let highestCount = 0;

  for (const [eco, count] of ecosystemCounts.entries()) {
    if (count > highestCount) {
      highestCount = count;
      primaryEcosystem = eco;
    }
  }

  return primaryEcosystem;
};

const parseCycloneDxJson = (content, filename) => {
  let parsed;

  try {
    parsed = JSON.parse(content);
  } catch {
    return {
      error: {
        code: "malformed_json",
        message: "CycloneDX SBOM is not valid JSON.",
      },
      ok: false,
    };
  }

  if (!isPlainRecord(parsed) || parsed.bomFormat !== "CycloneDX") {
    return {
      error: {
        code: "invalid_format_structure",
        message: 'CycloneDX SBOM must include bomFormat: "CycloneDX".',
      },
      ok: false,
    };
  }

  const meta = isPlainRecord(parsed.metadata) ? parsed.metadata : undefined;
  const timestamp = readNonEmptyString(meta?.timestamp);
  const authors = Array.isArray(meta?.authors)
    ? meta.authors
        .map((author) =>
          isPlainRecord(author)
            ? (readNonEmptyString(author.name) ??
              readNonEmptyString(author.email))
            : undefined
        )
        .filter(Boolean)
    : [];

  let supplier;

  if (isPlainRecord(meta?.supplier)) {
    supplier = readNonEmptyString(meta.supplier.name);
  } else if (isPlainRecord(meta?.manufacture)) {
    supplier = readNonEmptyString(meta.manufacture.name);
  }

  const hasTools = Array.isArray(meta?.tools)
    ? meta.tools.length > 0
    : isPlainRecord(meta?.tools) &&
      (Array.isArray(meta.tools.components) ||
        Array.isArray(meta.tools.services));

  let rootComponent;

  if (isPlainRecord(meta?.component)) {
    const rootName = readNonEmptyString(meta.component.name);

    if (rootName) {
      const rootVersion = readNonEmptyString(meta.component.version);
      const rootPurl = readNonEmptyString(meta.component.purl);
      rootComponent = {
        bomRef:
          readNonEmptyString(meta.component["bom-ref"]) ??
          rootPurl ??
          `root:${rootName}@${rootVersion ?? "0.0.0"}`,
        name: rootName,
        purl: rootPurl,
        type: readNonEmptyString(meta.component.type) ?? "application",
        version: rootVersion,
      };
    }
  }

  const metadata = {
    authors,
    bomFormat: readNonEmptyString(parsed.bomFormat),
    hasCreatorOrSupplier: Boolean(authors.length > 0 || supplier || hasTools),
    hasRootComponent: Boolean(rootComponent),
    hasTimestamp: Boolean(timestamp),
    rootComponent,
    serialNumber: readNonEmptyString(parsed.serialNumber),
    specVersion: readNonEmptyString(parsed.specVersion),
    supplier,
    timestamp,
    version: typeof parsed.version === "number" ? parsed.version : undefined,
  };

  const componentMap = new Map();
  collectCycloneDxComponents(parsed.components, 0, componentMap, filename);
  const components = [...componentMap.values()];

  if (components.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "CycloneDX SBOM does not contain any components.",
      },
      ok: false,
    };
  }

  const dependencies = [];

  if (Array.isArray(parsed.dependencies)) {
    for (const rawDep of parsed.dependencies) {
      if (!isPlainRecord(rawDep)) {
        continue;
      }

      const ref = readNonEmptyString(rawDep.ref);

      if (!ref) {
        continue;
      }

      const dependsOn = Array.isArray(rawDep.dependsOn)
        ? rawDep.dependsOn.map(readNonEmptyString).filter(Boolean)
        : [];
      dependencies.push({ dependsOn: [...new Set(dependsOn)], ref });
    }
  }

  if (metadata.rootComponent && dependencies.length > 0) {
    const rootEdge = dependencies.find(
      (edge) => edge.ref === metadata.rootComponent.bomRef
    );

    if (rootEdge) {
      const directSet = new Set(rootEdge.dependsOn);

      for (const component of components) {
        component.dependencyScope = directSet.has(component.bomRef)
          ? "direct"
          : "transitive";
      }
    }
  }

  const capped = applyComponentCap(components, dependencies);

  return {
    data: {
      ...capped,
      detectedFormat: "cyclonedx",
      ecosystem: resolvePrimaryEcosystem(capped.components),
      filename,
      metadata,
      parseWarnings: [],
    },
    ok: true,
  };
};

// --- SPDX 2.2 / 2.3 JSON ---

const cleanSpdxValue = (raw) => {
  const text = readNonEmptyString(raw);

  if (!text || SPDX_IGNORED_VALUES.has(text.toUpperCase())) {
    return undefined;
  }

  return text;
};

const parseSpdxJson = (content, filename) => {
  let parsed;

  try {
    parsed = JSON.parse(content);
  } catch {
    return {
      error: {
        code: "malformed_json",
        message: "SPDX SBOM is not valid JSON.",
      },
      ok: false,
    };
  }

  const spdxVersionRaw = isPlainRecord(parsed)
    ? readNonEmptyString(parsed.spdxVersion)
    : undefined;

  if (
    !isPlainRecord(parsed) ||
    !spdxVersionRaw?.toUpperCase().startsWith("SPDX-")
  ) {
    return {
      error: {
        code: "invalid_format_structure",
        message: 'SPDX SBOM must include spdxVersion starting with "SPDX-".',
      },
      ok: false,
    };
  }

  const versionMatch = spdxVersionRaw.match(SPDX_VERSION_RE);
  const specVersion = versionMatch?.groups?.ver ?? spdxVersionRaw;

  const creationInfo = isPlainRecord(parsed.creationInfo)
    ? parsed.creationInfo
    : undefined;
  const timestamp = readNonEmptyString(creationInfo?.created);
  const creators = Array.isArray(creationInfo?.creators)
    ? creationInfo.creators.map(readNonEmptyString).filter(Boolean)
    : [];

  const describedIds = new Set();

  if (Array.isArray(parsed.documentDescribes)) {
    for (const id of parsed.documentDescribes) {
      const cleanId = readNonEmptyString(id);

      if (cleanId) {
        describedIds.add(cleanId);
      }
    }
  }

  const relationships = Array.isArray(parsed.relationships)
    ? parsed.relationships
    : [];

  for (const rel of relationships) {
    if (!isPlainRecord(rel)) {
      continue;
    }

    if (
      readNonEmptyString(rel.relationshipType)?.toUpperCase() === "DESCRIBES"
    ) {
      const target = readNonEmptyString(rel.relatedSpdxElement);

      if (target) {
        describedIds.add(target);
      }
    }
  }

  const rawPackages = Array.isArray(parsed.packages) ? parsed.packages : [];

  if (rawPackages.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "SPDX SBOM does not contain any packages.",
      },
      ok: false,
    };
  }

  let rootSpdxId;
  let rootComponent;

  if (describedIds.size > 0 && rawPackages.length > 1) {
    for (const pkg of rawPackages) {
      if (!isPlainRecord(pkg)) {
        continue;
      }

      const spdxId = readNonEmptyString(pkg.SPDXID);

      if (spdxId && describedIds.has(spdxId)) {
        rootSpdxId = spdxId;
        rootComponent = {
          bomRef: spdxId,
          name: readNonEmptyString(pkg.name) ?? spdxId,
          type: "application",
          version: readNonEmptyString(pkg.versionInfo),
        };
        break;
      }
    }
  }

  if (!rootComponent) {
    const docName = readNonEmptyString(parsed.name);

    if (docName) {
      rootSpdxId = readNonEmptyString(parsed.SPDXID) ?? "SPDXRef-DOCUMENT";
      rootComponent = {
        bomRef: rootSpdxId,
        name: docName,
        type: "application",
      };
    }
  }

  const spdxIdToBomRef = new Map();

  if (rootSpdxId && rootComponent) {
    spdxIdToBomRef.set(rootSpdxId, rootComponent.bomRef);
  }

  const componentMap = new Map();

  for (const pkg of rawPackages) {
    if (!isPlainRecord(pkg)) {
      continue;
    }

    const spdxId = readNonEmptyString(pkg.SPDXID);

    if (spdxId && spdxId === rootSpdxId && rawPackages.length > 1) {
      continue;
    }

    const name = readNonEmptyString(pkg.name);

    if (!name) {
      continue;
    }

    const version = readNonEmptyString(pkg.versionInfo) ?? "";
    let purl;
    let cpe;

    if (Array.isArray(pkg.externalRefs)) {
      for (const ext of pkg.externalRefs) {
        if (!isPlainRecord(ext)) {
          continue;
        }

        const refType = readNonEmptyString(ext.referenceType)?.toLowerCase();
        const locator = readNonEmptyString(ext.referenceLocator);

        if (!locator) {
          continue;
        }

        if (refType === "purl" && !purl) {
          purl = locator;
        } else if (
          (refType === "cpe23type" || refType === "cpe22type") &&
          !cpe
        ) {
          cpe = locator;
        }
      }
    }

    const hashes = [];

    if (Array.isArray(pkg.checksums)) {
      for (const checksum of pkg.checksums) {
        if (!isPlainRecord(checksum)) {
          continue;
        }

        const alg = normalizeHashAlg(checksum.algorithm);
        const value = readNonEmptyString(checksum.checksumValue);

        if (alg && value) {
          hashes.push({ alg, content: value.toLowerCase() });
        }
      }
    }

    const licenses = [];
    const concluded = cleanSpdxValue(pkg.licenseConcluded);
    const declared = cleanSpdxValue(pkg.licenseDeclared);

    if (concluded) {
      licenses.push(concluded);
    } else if (declared) {
      licenses.push(declared);
    }

    const supplier = cleanSpdxValue(pkg.supplier);
    const bomRef = purl ?? spdxId ?? `spdx:${name}@${version || "unknown"}`;

    if (spdxId) {
      spdxIdToBomRef.set(spdxId, bomRef);
    }

    mergeComponentIntoMap(componentMap, {
      bomRef,
      cpe,
      dependencyScope: "unknown",
      ecosystem: inferEcosystemFromPurl(purl),
      hashes,
      isExactVersion: version.length > 0,
      licenses,
      name,
      purl,
      sourceFiles: filename ? [filename] : [],
      supplier,
      version,
    });
  }

  const components = [...componentMap.values()];

  if (components.length === 0) {
    return {
      error: {
        code: "no_components_found",
        message: "SPDX SBOM does not contain any third-party components.",
      },
      ok: false,
    };
  }

  const depMap = new Map();

  for (const rel of relationships) {
    if (!isPlainRecord(rel)) {
      continue;
    }

    const relType = readNonEmptyString(rel.relationshipType)?.toUpperCase();

    if (relType !== "DEPENDS_ON" && relType !== "DEPENDENCY_OF") {
      continue;
    }

    const leftId = readNonEmptyString(rel.spdxElementId);
    const rightId = readNonEmptyString(rel.relatedSpdxElement);

    if (!leftId || !rightId) {
      continue;
    }

    const sourceId = relType === "DEPENDS_ON" ? leftId : rightId;
    const targetId = relType === "DEPENDS_ON" ? rightId : leftId;
    const sourceRef = spdxIdToBomRef.get(sourceId);
    const targetRef = spdxIdToBomRef.get(targetId);

    if (!sourceRef || !targetRef || sourceRef === targetRef) {
      continue;
    }

    const set = depMap.get(sourceRef) ?? new Set();
    set.add(targetRef);
    depMap.set(sourceRef, set);
  }

  const dependencies = [...depMap.entries()].map(([ref, targets]) => ({
    dependsOn: [...targets],
    ref,
  }));

  if (rootComponent && depMap.has(rootComponent.bomRef)) {
    const directRefs = depMap.get(rootComponent.bomRef);

    for (const component of components) {
      component.dependencyScope = directRefs.has(component.bomRef)
        ? "direct"
        : "transitive";
    }
  }

  const capped = applyComponentCap(components, dependencies);
  const orgCreator = creators.find((c) => c.startsWith("Organization:"));

  return {
    data: {
      ...capped,
      detectedFormat: "spdx",
      ecosystem: resolvePrimaryEcosystem(capped.components),
      filename,
      metadata: {
        authors: creators,
        bomFormat: "SPDX",
        hasCreatorOrSupplier: creators.length > 0,
        hasRootComponent: Boolean(rootComponent),
        hasTimestamp: Boolean(timestamp),
        rootComponent,
        serialNumber: readNonEmptyString(parsed.documentNamespace),
        specVersion,
        supplier: orgCreator
          ? orgCreator.slice("Organization:".length).trim()
          : undefined,
        timestamp,
      },
      parseWarnings: [],
    },
    ok: true,
  };
};

// --- Entrypoint & Multi-File Aggregation ---

const parseCraInput = ({ content, filename }) => {
  if (typeof content !== "string" || content.trim().length === 0) {
    return {
      error: { code: "empty_input", message: "Input file is empty." },
      ok: false,
    };
  }

  if (Buffer.byteLength(content, "utf-8") > MAX_FILE_SIZE_BYTES) {
    return {
      error: {
        code: "input_too_large",
        message: "Input file exceeds the maximum allowed size (5 MB).",
      },
      ok: false,
    };
  }

  if (content.split(/\r?\n/u).length > MAX_FILE_LINES) {
    return {
      error: {
        code: "too_many_lines",
        message: "Input file exceeds the maximum allowed line count.",
      },
      ok: false,
    };
  }

  const format = detectCraInputFormat(filename, content);

  switch (format) {
    case "package-lock":
      return parsePackageLockJson(content, filename);
    case "pnpm-lock":
      return parsePnpmLockYaml(content, filename);
    case "yarn-lock":
      return parseYarnLock(content, filename);
    case "cargo-lock":
      return parseCargoLock(content, filename);
    case "go-mod":
      return parseGoMod(content, filename);
    case "requirements-txt":
      return parseRequirementsTxt(content, filename);
    case "poetry-lock":
      return parsePoetryLock(content, filename);
    case "cyclonedx":
      return parseCycloneDxJson(content, filename);
    case "spdx":
      return parseSpdxJson(content, filename);
    default:
      return {
        error: {
          code: "unsupported_format",
          message:
            "Unsupported or unrecognized SBOM/lockfile format. Supported formats: CycloneDX 1.4/1.5/1.6 JSON, SPDX 2.2/2.3 JSON, package-lock.json, pnpm-lock.yaml, yarn.lock, Cargo.lock, go.mod, requirements.txt, and poetry.lock.",
        },
        ok: false,
      };
  }
};

const aggregateParsedSboms = (parsedList) => {
  if (parsedList.length === 0) {
    throw new Error("Cannot aggregate an empty list of parsed SBOMs.");
  }

  if (parsedList.length === 1) {
    const single = parsedList[0];

    return {
      ...single,
      scannedFiles: [single.filename].filter(Boolean),
      scannedFormats: [single.detectedFormat],
    };
  }

  const componentMap = new Map();
  const depMap = new Map();
  const parseWarnings = [];
  const scannedFiles = [];
  const scannedFormats = [];
  let standardizedCount = 0;
  let bestSbomMetadata = null;
  let bestSbomFormat = null;

  for (const item of parsedList) {
    if (item.filename) {
      scannedFiles.push(item.filename);
    }

    scannedFormats.push(item.detectedFormat);
    parseWarnings.push(...item.parseWarnings);

    if (item.detectedFormat === "cyclonedx" || item.detectedFormat === "spdx") {
      standardizedCount += 1;

      if (!bestSbomMetadata) {
        bestSbomMetadata = item.metadata;
        bestSbomFormat = item.detectedFormat;
      }
    }

    for (const component of item.components) {
      mergeComponentIntoMap(componentMap, { ...component });
    }

    for (const edge of item.dependencies) {
      const set = depMap.get(edge.ref) ?? new Set();

      for (const target of edge.dependsOn) {
        set.add(target);
      }

      depMap.set(edge.ref, set);
    }
  }

  const components = [...componentMap.values()];
  const dependencies = [...depMap.entries()].map(([ref, targets]) => ({
    dependsOn: [...targets],
    ref,
  }));
  const capped = applyComponentCap(components, dependencies);

  const firstWithRoot = parsedList.find(
    (item) => item.metadata.hasRootComponent
  );
  const metadata = bestSbomMetadata ?? {
    authors: [],
    hasCreatorOrSupplier: parsedList.some(
      (item) => item.metadata.hasCreatorOrSupplier
    ),
    hasRootComponent: Boolean(firstWithRoot),
    hasTimestamp: parsedList.some((item) => item.metadata.hasTimestamp),
    rootComponent: firstWithRoot?.metadata.rootComponent,
  };

  let detectedFormat = parsedList[0].detectedFormat;

  if (standardizedCount === parsedList.length && bestSbomFormat) {
    detectedFormat = bestSbomFormat;
  } else if (standardizedCount > 0) {
    detectedFormat = "mixed-sbom-and-lockfile";
  }

  return {
    ...capped,
    detectedFormat,
    ecosystem: resolvePrimaryEcosystem(capped.components),
    filename: scannedFiles[0],
    metadata,
    parseWarnings: [...new Set(parseWarnings)],
    scannedFiles,
    scannedFormats: [...new Set(scannedFormats)],
  };
};

// --- feeds.mjs ---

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

const fetchCisaKevFeed = async ({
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

const fetchEnisaEuvdFeed = async ({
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

const enrichVulnerabilities = async (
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

// --- scorer.mjs ---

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

const normalizeMinGradeInput = (raw) => {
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

const meetsMinGrade = (actualGrade, minGrade) => {
  if (!minGrade) {
    return true;
  }

  return (GRADE_RANK[actualGrade] ?? 0) >= (GRADE_RANK[minGrade] ?? 0);
};

const scoreCraReadiness = (parsed, enrichment) => {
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

// --- reports.mjs ---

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

const buildCycloneDx15Json = (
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

const buildSarifReport = ({ enrichment, parsed, score }) => {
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

const buildStepSummaryMarkdown = ({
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

const buildSummaryJson = ({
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

// --- ingest.mjs ---

const REPO_FULL_NAME_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const TAG_NAME_RE = /^[A-Za-z0-9._/@+-]+$/u;
const COMMIT_SHA_RE = /^[0-9a-f]{7,40}$/iu;

const buildIngestPayload = ({
  commitSha,
  parsed,
  repoFullName,
  singleFile,
  tagName,
}) => {
  const cleanRepo = readNonEmptyString(repoFullName);

  if (!cleanRepo || !REPO_FULL_NAME_RE.test(cleanRepo)) {
    throw new Error(
      `Invalid repository "${repoFullName ?? ""}" for CRAVigil ingest. Expected "owner/repo" format.`
    );
  }

  let cleanTag = readNonEmptyString(tagName) ?? "unreleased";

  if (cleanTag.length > 128) {
    cleanTag = cleanTag.slice(0, 128);
  }

  if (!TAG_NAME_RE.test(cleanTag)) {
    cleanTag = cleanTag.replaceAll(/[^A-Za-z0-9._/@+-]/gu, "-").slice(0, 128);
  }

  if (!cleanTag || !TAG_NAME_RE.test(cleanTag)) {
    throw new Error(
      `Invalid release-tag "${tagName ?? ""}" for CRAVigil ingest.`
    );
  }

  const cleanCommit = readNonEmptyString(commitSha);
  const validCommit =
    cleanCommit && COMMIT_SHA_RE.test(cleanCommit) ? cleanCommit : undefined;

  let content;
  let filename;

  if (
    singleFile &&
    NATIVE_INGEST_FORMATS.has(parsed.detectedFormat) &&
    singleFile.content.length <= MAX_INGEST_CONTENT_CHARS
  ) {
    content = singleFile.content;
    filename = singleFile.filename.slice(0, 255);
  } else {
    const cdx = buildCycloneDx15Json(parsed);
    let serialized = JSON.stringify(cdx);

    if (serialized.length > MAX_INGEST_CONTENT_CHARS) {
      const compactCdx = {
        ...cdx,
        components: cdx.components.slice(0, 300),
      };
      serialized = JSON.stringify(compactCdx);
    }

    if (serialized.length > MAX_INGEST_CONTENT_CHARS) {
      throw new Error(
        "Serialized SBOM snapshot exceeds the CRAVigil ingest size limit."
      );
    }

    content = serialized;
    filename = "cravigil-release.cdx.json";
  }

  return {
    ...(validCommit ? { commitSha: validCommit } : {}),
    content,
    filename,
    repoFullName: cleanRepo,
    tagName: cleanTag,
  };
};

const syncSnapshotToCravigil = async ({
  apiKey,
  apiUrl = DEFAULT_CRAVIGIL_API_URL,
  commitSha,
  dnsLookupFn,
  fetchImpl = fetch,
  parsed,
  repoFullName,
  singleFile,
  tagName,
  timeoutMs = INGEST_TIMEOUT_MS,
}) => {
  const cleanKey = readNonEmptyString(apiKey);

  if (!cleanKey) {
    return { attempted: false, ok: true };
  }

  const targetUrl = readNonEmptyString(apiUrl) ?? DEFAULT_CRAVIGIL_API_URL;
  const urlValidation = await resolveAndValidateSafeHttpsUrl(
    targetUrl,
    dnsLookupFn
  );

  if (!urlValidation.ok) {
    throw new Error(
      `Invalid cravigil-api-url: ${redactSecret(urlValidation.reason, cleanKey)}`
    );
  }

  const payload = buildIngestPayload({
    commitSha,
    parsed,
    repoFullName,
    singleFile,
    tagName,
  });

  try {
    const response = await fetchImpl(urlValidation.normalizedUrl, {
      body: JSON.stringify(payload),
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${cleanKey}`,
        "Content-Type": "application/json",
        "User-Agent": `cravigil-sbom-action/${ACTION_VERSION}`,
      },
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    });

    let bodyJson = null;

    try {
      bodyJson = await response.json();
    } catch {
      bodyJson = null;
    }

    if (!response.ok) {
      const serverError = isPlainRecord(bodyJson)
        ? readNonEmptyString(bodyJson.error)
        : undefined;
      const reason = redactSecret(
        serverError ?? `HTTP ${response.status}`,
        cleanKey
      );

      return {
        attempted: true,
        error: `CRAVigil ingest failed (${response.status}): ${reason}`,
        ok: false,
        repoFullName: payload.repoFullName,
        status: response.status,
        tagName: payload.tagName,
      };
    }

    return {
      attempted: true,
      ok: true,
      releaseCreated: isPlainRecord(bodyJson)
        ? Boolean(bodyJson.releaseCreated)
        : undefined,
      releaseSbomId: isPlainRecord(bodyJson)
        ? readNonEmptyString(bodyJson.releaseSbomId)
        : undefined,
      repoFullName: payload.repoFullName,
      status: response.status,
      tagName: payload.tagName,
    };
  } catch (error) {
    const safeMsg = redactSecret(
      error instanceof Error ? error.message : String(error),
      cleanKey
    );

    return {
      attempted: true,
      error: `CRAVigil ingest network error: ${safeMsg}`,
      ok: false,
      repoFullName: payload.repoFullName,
      tagName: payload.tagName,
    };
  }
};

// --- github.mjs ---

const readActionInput = (name, env = process.env) => {
  const key = `INPUT_${name.replaceAll(" ", "_").toUpperCase()}`;

  return (env[key] ?? "").trim();
};

const createGitHubIO = ({
  env = process.env,
  stderr = process.stderr,
  stdout = process.stdout,
} = {}) => {
  const secrets = [];

  const sanitize = (text) => {
    let output = String(text ?? "");

    for (const secret of secrets) {
      output = redactSecret(output, secret);
    }

    return output;
  };

  const addMask = (secret) => {
    if (typeof secret !== "string" || secret.length === 0) {
      return;
    }

    secrets.push(secret);

    for (const line of secret.split(/\r?\n/u)) {
      if (line.length > 0) {
        stdout.write(`::add-mask::${escapeGitHubCommandValue(line)}\n`);
      }
    }
  };

  const info = (message) => {
    stdout.write(`${sanitize(message)}\n`);
  };

  const notice = (message) => {
    stdout.write(`::notice::${escapeGitHubCommandValue(sanitize(message))}\n`);
  };

  const warning = (message) => {
    stdout.write(`::warning::${escapeGitHubCommandValue(sanitize(message))}\n`);
  };

  const error = (message) => {
    stdout.write(`::error::${escapeGitHubCommandValue(sanitize(message))}\n`);
  };

  const setOutput = (name, value) => {
    const safeValue = sanitize(String(value ?? ""));
    const outputFile = env.GITHUB_OUTPUT;

    if (!outputFile) {
      return;
    }

    let delimiter = `ghadelimiter_${randomBytes(16).toString("hex")}`;

    while (safeValue.includes(delimiter)) {
      delimiter = `ghadelimiter_${randomBytes(16).toString("hex")}`;
    }

    appendFileSync(
      outputFile,
      `${name}<<${delimiter}\n${safeValue}\n${delimiter}\n`,
      "utf-8"
    );
  };

  const writeStepSummary = (markdown) => {
    const summaryFile = env.GITHUB_STEP_SUMMARY;

    if (!summaryFile) {
      return;
    }

    appendFileSync(summaryFile, sanitize(markdown), "utf-8");
  };

  const logStderr = (message) => {
    stderr.write(`${sanitize(message)}\n`);
  };

  return {
    addMask,
    error,
    info,
    logStderr,
    notice,
    sanitize,
    setOutput,
    warning,
    writeStepSummary,
  };
};

// --- index.mjs ---

export const runAction = async ({
  cwd = process.cwd(),
  dnsLookupFn,
  env = process.env,
  fetchImpl = fetch,
  stderr = process.stderr,
  stdout = process.stdout,
} = {}) => {
  const io = createGitHubIO({ env, stderr, stdout });

  // Mask API key immediately before any other work so it can never appear in logs.
  const cravigilApiKey = readActionInput("cravigil-api-key", env);

  if (cravigilApiKey) {
    io.addMask(cravigilApiKey);
  }

  try {
    const workspaceRoot =
      (env.GITHUB_WORKSPACE ?? "").trim().length > 0
        ? env.GITHUB_WORKSPACE.trim()
        : cwd;
    const targetPath = readActionInput("path", env) || ".";
    const failOnKev = parseBooleanInput(
      readActionInput("fail-on-kev", env),
      true
    );
    const bsiMinGrade = normalizeMinGradeInput(
      readActionInput("bsi-min-grade", env)
    );
    const sarifFileInput = readActionInput("sarif-file", env);
    const cravigilApiUrl =
      readActionInput("cravigil-api-url", env) || DEFAULT_CRAVIGIL_API_URL;
    const releaseTag =
      readActionInput("release-tag", env) || (env.GITHUB_REF_NAME ?? "").trim();
    const repository =
      readActionInput("repository", env) ||
      (env.GITHUB_REPOSITORY ?? "").trim();

    const discovery = discoverScanTargets(workspaceRoot, targetPath);

    for (const warningMsg of discovery.warnings) {
      io.warning(warningMsg);
    }

    if (discovery.files.length === 0) {
      throw new Error(
        `No supported lockfiles or CycloneDX/SPDX SBOM files were found under "${targetPath}".`
      );
    }

    const parsedList = [];
    let singleFilePayload = null;

    for (const file of discovery.files) {
      const content = readFileSync(file.absolutePath, "utf-8");
      const parsed = parseCraInput({ content, filename: file.relativePath });

      if (!parsed.ok) {
        if (discovery.files.length === 1) {
          throw new Error(
            `Failed to parse "${file.relativePath}": ${parsed.error.message}`
          );
        }

        io.warning(`Skipped "${file.relativePath}": ${parsed.error.message}`);
        continue;
      }

      parsedList.push(parsed.data);

      if (discovery.files.length === 1) {
        singleFilePayload = {
          content,
          filename: path.basename(file.relativePath),
        };
      }
    }

    if (parsedList.length === 0) {
      throw new Error(
        `No valid lockfiles or SBOM components could be parsed under "${targetPath}".`
      );
    }

    const aggregated = aggregateParsedSboms(parsedList);
    const filesScanned = aggregated.scannedFiles;

    for (const warn of aggregated.parseWarnings) {
      io.warning(warn);
    }

    const enrichment = await enrichVulnerabilities(aggregated.components, {
      fetchImpl,
    });

    for (const feedWarn of enrichment.feedWarnings) {
      io.warning(feedWarn);
    }

    const score = scoreCraReadiness(aggregated, enrichment);

    let sarifRelativePath = "";

    if (sarifFileInput) {
      const safeSarif = resolveSafeWorkspacePath(
        discovery.realRoot,
        sarifFileInput,
        { label: "sarif-file", mustExist: false }
      );
      const sarifReport = buildSarifReport({
        enrichment,
        parsed: aggregated,
        score,
      });

      mkdirSync(path.dirname(safeSarif.absolutePath), { recursive: true });
      writeFileSync(
        safeSarif.absolutePath,
        `${JSON.stringify(sarifReport, null, 2)}\n`,
        "utf-8"
      );
      sarifRelativePath = safeSarif.relativePath;
      io.info(`SARIF 2.1.0 report written to ${sarifRelativePath}`);
    }

    const ingestResult = await syncSnapshotToCravigil({
      apiKey: cravigilApiKey,
      apiUrl: cravigilApiUrl,
      commitSha: env.GITHUB_SHA,
      dnsLookupFn,
      fetchImpl,
      parsed: aggregated,
      repoFullName: repository,
      singleFile: singleFilePayload,
      tagName: releaseTag,
    });

    if (ingestResult.attempted) {
      if (ingestResult.ok) {
        io.info(
          `Synced release snapshot (${ingestResult.repoFullName}@${ingestResult.tagName}) to CRAVigil.`
        );
      } else {
        io.error(ingestResult.error ?? "Failed to sync snapshot to CRAVigil.");
      }
    }

    const summaryJson = buildSummaryJson({
      enrichment,
      filesScanned,
      ingestResult,
      parsed: aggregated,
      sarifPath: sarifRelativePath,
      score,
    });

    const summaryMarkdown = buildStepSummaryMarkdown({
      enrichment,
      filesScanned,
      hasApiKey: Boolean(cravigilApiKey),
      ingestResult,
      parsed: aggregated,
      score,
    });

    io.writeStepSummary(summaryMarkdown);

    io.setOutput("grade", score.grade);
    io.setOutput("bsi-score", String(score.score));
    io.setOutput("components-count", String(aggregated.components.length));
    io.setOutput("kev-count", String(enrichment.kevMatchCount));
    io.setOutput("euvd-count", String(enrichment.euvdMatchCount));
    io.setOutput("osv-count", String(enrichment.findings.length));
    io.setOutput("files-scanned", filesScanned.join(","));
    io.setOutput("sarif-path", sarifRelativePath);
    io.setOutput("summary-json", summaryJson);

    io.info(
      `CRAVigil EU CRA Check complete: Grade ${score.grade} (${score.score}/100) | Components: ${aggregated.components.length} | KEV: ${enrichment.kevMatchCount} | EUVD: ${enrichment.euvdMatchCount} | OSV: ${enrichment.findings.length} | Files: ${filesScanned.join(", ")}`
    );

    const failureReasons = [];

    if (
      failOnKev &&
      (enrichment.kevMatchCount > 0 || enrichment.euvdMatchCount > 0)
    ) {
      failureReasons.push(
        `Found ${enrichment.kevMatchCount} CISA KEV and ${enrichment.euvdMatchCount} ENISA EUVD actively exploited vulnerability match(es) (fail-on-kev is enabled).`
      );
    }

    if (bsiMinGrade && !meetsMinGrade(score.grade, bsiMinGrade)) {
      failureReasons.push(
        `BSI TR-03183-2 readiness grade ${score.grade} (${score.score}/100) is below required minimum grade ${bsiMinGrade}.`
      );
    }

    if (ingestResult.attempted && !ingestResult.ok) {
      failureReasons.push(
        ingestResult.error ?? "CRAVigil release archive sync failed."
      );
    }

    if (failureReasons.length > 0) {
      for (const reason of failureReasons) {
        io.error(reason);
      }

      return {
        enrichment,
        exitCode: 1,
        failureReasons,
        filesScanned,
        ingestResult,
        parsed: aggregated,
        sarifPath: sarifRelativePath,
        score,
        summaryJson,
        summaryMarkdown,
      };
    }

    return {
      enrichment,
      exitCode: 0,
      failureReasons: [],
      filesScanned,
      ingestResult,
      parsed: aggregated,
      sarifPath: sarifRelativePath,
      score,
      summaryJson,
      summaryMarkdown,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    io.error(message);

    return {
      exitCode: 1,
      failureReasons: [io.sanitize(message)],
    };
  }
};

const isDirectExecution = () => {
  if (!process.argv[1]) {
    return false;
  }

  try {
    return (
      realpathSync(path.resolve(process.argv[1])) ===
      realpathSync(fileURLToPath(import.meta.url))
    );
  } catch {
    return false;
  }
};

if (isDirectExecution()) {
  const result = await runAction();
  process.exitCode = result.exitCode;
}
