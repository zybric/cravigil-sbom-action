import path from "node:path";

import { HASH_ALG_MAP, PURL_TYPE_TO_ECOSYSTEM } from "./constants.mjs";

const SRI_TOKEN_RE =
  /^(?<alg>sha512|sha384|sha256|sha1)-(?<digest>[A-Za-z0-9+/=]+)$/u;

export const isPlainRecord = (value) =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export const readString = (value, fallback = "") =>
  typeof value === "string" ? value.trim() : fallback;

export const readNonEmptyString = (value) => {
  if (typeof value !== "string") {
    return undefined;
  }

  const trimmed = value.trim();

  return trimmed.length > 0 ? trimmed : undefined;
};

export const stripQuotes = (value) => {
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

export const normalizeHashAlg = (raw) => {
  if (typeof raw !== "string") {
    return undefined;
  }

  return HASH_ALG_MAP[raw.trim().toLowerCase()];
};

export const parseSriHashes = (integrity) => {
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

export const buildNpmPurl = (name, version) => {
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

export const buildCargoPurl = (name, version) =>
  name && version
    ? `pkg:cargo/${encodeURIComponent(name)}@${encodeURIComponent(version)}`
    : undefined;

export const buildGoPurl = (mod, version) => {
  if (!mod || !version) {
    return undefined;
  }

  const encodedPath = mod
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");

  return `pkg:golang/${encodedPath}@${encodeURIComponent(version)}`;
};

export const normalizePypiName = (name) =>
  name
    .trim()
    .toLowerCase()
    .replaceAll(/[._-]+/gu, "-");

export const buildPypiPurl = (name, version) => {
  const normalized = normalizePypiName(name);

  if (!normalized || !version) {
    return undefined;
  }

  return `pkg:pypi/${encodeURIComponent(normalized)}@${encodeURIComponent(version)}`;
};

export const inferEcosystemFromPurl = (purl) => {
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

export const toPosixRelativePath = (workspaceRoot, absolutePath) => {
  const rel = path.relative(workspaceRoot, absolutePath);

  return rel.split(path.sep).join("/");
};

export const escapeMarkdownCell = (value) => {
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

export const escapeMarkdownInline = (value) =>
  escapeMarkdownCell(value).replaceAll("*", "\\*").replaceAll("_", "\\_");

export const escapeGitHubCommandValue = (value) =>
  String(value ?? "")
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A");

export const redactSecret = (text, secret) => {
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

export const parseBooleanInput = (raw, defaultValue) => {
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
