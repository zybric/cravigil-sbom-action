import {
  ACTION_VERSION,
  DEFAULT_CRAVIGIL_API_URL,
  INGEST_TIMEOUT_MS,
  MAX_INGEST_CONTENT_CHARS,
  NATIVE_INGEST_FORMATS,
} from "./constants.mjs";
import { buildCycloneDx15Json } from "./reports.mjs";
import { resolveAndValidateSafeHttpsUrl } from "./security.mjs";
import { isPlainRecord, readNonEmptyString, redactSecret } from "./utils.mjs";

const REPO_FULL_NAME_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const TAG_NAME_RE = /^[A-Za-z0-9._/@+-]+$/u;
const COMMIT_SHA_RE = /^[0-9a-f]{7,40}$/iu;

export const buildIngestPayload = ({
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

export const syncSnapshotToCravigil = async ({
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
