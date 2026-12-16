import {
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import path from "node:path";

import {
  IGNORED_DIRECTORY_NAMES,
  MAX_FILE_SIZE_BYTES,
  MAX_SCANNED_FILES,
  MAX_WALK_DEPTH,
  MAX_WALK_ENTRIES,
} from "./constants.mjs";
import { isPathInsideRoot, resolveSafeWorkspacePath } from "./security.mjs";
import { isPlainRecord, toPosixRelativePath } from "./utils.mjs";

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

export const discoverScanTargets = (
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
