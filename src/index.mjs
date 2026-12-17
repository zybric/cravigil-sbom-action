import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { DEFAULT_CRAVIGIL_API_URL } from "./constants.mjs";
import { discoverScanTargets } from "./discovery.mjs";
import { enrichVulnerabilities } from "./feeds.mjs";
import { createGitHubIO, readActionInput } from "./github.mjs";
import { syncSnapshotToCravigil } from "./ingest.mjs";
import { aggregateParsedSboms, parseCraInput } from "./parsers.mjs";
import {
  buildSarifReport,
  buildStepSummaryMarkdown,
  buildSummaryJson,
} from "./reports.mjs";
import {
  meetsMinGrade,
  normalizeMinGradeInput,
  scoreCraReadiness,
} from "./scorer.mjs";
import { resolveSafeWorkspacePath } from "./security.mjs";
import { parseBooleanInput } from "./utils.mjs";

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
