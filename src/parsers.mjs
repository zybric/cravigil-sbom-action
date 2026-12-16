import {
  MAX_FILE_LINES,
  MAX_FILE_SIZE_BYTES,
  MAX_SCAN_COMPONENTS,
} from "./constants.mjs";
import {
  buildCargoPurl,
  buildGoPurl,
  buildNpmPurl,
  buildPypiPurl,
  inferEcosystemFromPurl,
  isPlainRecord,
  normalizeHashAlg,
  normalizePypiName,
  parseSriHashes,
  readNonEmptyString,
  stripQuotes,
} from "./utils.mjs";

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

export const detectCraInputFormat = (filename, content) => {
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

export const parseCraInput = ({ content, filename }) => {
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

export const aggregateParsedSboms = (parsedList) => {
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
