import { lookup as dnsLookup } from "node:dns/promises";
import { existsSync, lstatSync, realpathSync } from "node:fs";
import path from "node:path";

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

export const isPathInsideRoot = (realRoot, candidatePath) => {
  const relative = path.relative(realRoot, candidatePath);

  return (
    relative === "" ||
    (!relative.startsWith("..") && !path.isAbsolute(relative))
  );
};

export const resolveSafeWorkspacePath = (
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

export const isBlockedIpAddress = (rawIp) => {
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

export const validateSafeHttpsUrl = (rawUrl) => {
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

export const resolveAndValidateSafeHttpsUrl = async (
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
