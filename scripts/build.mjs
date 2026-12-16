import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(SCRIPT_DIR, "..");
const SRC_DIR = path.join(ROOT_DIR, "src");
const DIST_FILE = path.join(ROOT_DIR, "dist", "index.mjs");

const ORDERED_MODULES = [
  "constants.mjs",
  "utils.mjs",
  "security.mjs",
  "discovery.mjs",
  "parsers.mjs",
  "feeds.mjs",
  "scorer.mjs",
  "reports.mjs",
  "ingest.mjs",
  "github.mjs",
  "index.mjs",
];

const NODE_IMPORT_RE =
  /^import\s+(?<clause>[\s\S]*?)\s+from\s+["'](?<specifier>[^"']+)["'];?\s*$/u;

const parseImportClause = (clause) => {
  const trimmed = clause.trim();
  const named = [];
  let defaultName = null;

  const braceStart = trimmed.indexOf("{");
  const braceEnd = trimmed.lastIndexOf("}");

  if (braceStart !== -1 && braceEnd > braceStart) {
    const before = trimmed.slice(0, braceStart).replace(/,\s*$/u, "").trim();

    if (before.length > 0) {
      defaultName = before;
    }

    const inside = trimmed.slice(braceStart + 1, braceEnd);

    for (const part of inside.split(",")) {
      const cleaned = part.trim();

      if (cleaned.length > 0) {
        named.push(cleaned);
      }
    }
  } else if (trimmed.length > 0) {
    defaultName = trimmed;
  }

  return { defaultName, named };
};

const extractImportsAndBody = (source, keepExports) => {
  const lines = source.split(/\r?\n/u);
  const nodeImports = [];
  const bodyLines = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (/^import\s/u.test(line)) {
      let statement = line;

      while (!statement.includes(" from ") && i + 1 < lines.length) {
        i += 1;
        statement += `\n${lines[i]}`;
      }

      const match = statement.match(NODE_IMPORT_RE);

      if (!match?.groups) {
        throw new Error(`Unsupported import statement:\n${statement}`);
      }

      const { clause, specifier } = match.groups;

      if (specifier.startsWith("node:")) {
        nodeImports.push({
          ...parseImportClause(clause),
          specifier,
        });
      } else if (!specifier.startsWith("./")) {
        throw new Error(
          `External runtime dependency import "${specifier}" is forbidden in zero-dependency Action build.`
        );
      }

      i += 1;
      continue;
    }

    if (
      !keepExports &&
      /^export\s+(?:const|let|var|function|async function|class)\s+/u.test(line)
    ) {
      bodyLines.push(line.replace(/^export\s+/u, ""));
    } else {
      bodyLines.push(line);
    }

    i += 1;
  }

  return {
    body: bodyLines.join("\n").trim(),
    nodeImports,
  };
};

export const buildBundleSource = () => {
  const mergedNodeImports = new Map();
  const sections = [];

  for (const filename of ORDERED_MODULES) {
    const fullPath = path.join(SRC_DIR, filename);
    const source = readFileSync(fullPath, "utf-8");
    const keepExports = filename === "index.mjs";
    const { body, nodeImports } = extractImportsAndBody(source, keepExports);

    for (const imp of nodeImports) {
      const entry = mergedNodeImports.get(imp.specifier) ?? {
        defaultName: null,
        named: new Set(),
      };

      if (imp.defaultName) {
        if (entry.defaultName && entry.defaultName !== imp.defaultName) {
          throw new Error(
            `Conflicting default imports for ${imp.specifier}: ${entry.defaultName} vs ${imp.defaultName}`
          );
        }

        entry.defaultName = imp.defaultName;
      }

      for (const name of imp.named) {
        entry.named.add(name);
      }

      mergedNodeImports.set(imp.specifier, entry);
    }

    sections.push(`// --- ${filename} ---\n\n${body}`);
  }

  const importLines = [...mergedNodeImports.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([specifier, entry]) => {
      const sortedNamed = [...entry.named].sort((a, b) => a.localeCompare(b));
      const parts = [];

      if (entry.defaultName) {
        parts.push(entry.defaultName);
      }

      if (sortedNamed.length > 0) {
        parts.push(`{ ${sortedNamed.join(", ")} }`);
      }

      return `import ${parts.join(", ")} from "${specifier}";`;
    });

  const header = [
    "// CRAVigil EU CRA SBOM & KEV Check — Built Artifact",
    "// License: MIT (Copyright (c) 2026 Zybric)",
    "// Generated deterministically by scripts/build.mjs — do not edit manually.",
    "",
  ].join("\n");

  return `${header}${importLines.join("\n")}\n\n${sections.join("\n\n")}\n`;
};

const runCli = () => {
  const checkOnly = process.argv.includes("--check");
  const expected = buildBundleSource();

  if (checkOnly) {
    let existing = "";

    try {
      existing = readFileSync(DIST_FILE, "utf-8");
    } catch {
      console.error("dist/index.mjs is missing. Run `npm run build`.");
      process.exitCode = 1;

      return;
    }

    if (existing !== expected) {
      console.error(
        "dist/index.mjs is out of date with src/. Run `npm run build` and commit the result."
      );
      process.exitCode = 1;

      return;
    }

    execFileSync(process.execPath, ["--check", DIST_FILE], {
      stdio: "inherit",
    });
    console.log("dist/index.mjs is up to date and passes Node syntax check.");

    return;
  }

  mkdirSync(path.dirname(DIST_FILE), { recursive: true });
  writeFileSync(DIST_FILE, expected, "utf-8");
  execFileSync(process.execPath, ["--check", DIST_FILE], { stdio: "inherit" });
  console.log(
    `Built ${path.relative(ROOT_DIR, DIST_FILE)} (${Buffer.byteLength(expected, "utf-8")} bytes).`
  );
};

if (
  process.argv[1] &&
  realpathSync(path.resolve(process.argv[1])) ===
    realpathSync(fileURLToPath(import.meta.url))
) {
  runCli();
}
