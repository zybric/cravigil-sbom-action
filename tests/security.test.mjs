import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

import { discoverScanTargets } from "../src/discovery.mjs";
import { createGitHubIO } from "../src/github.mjs";
import { syncSnapshotToCravigil } from "../src/ingest.mjs";
import { parseCraInput } from "../src/parsers.mjs";
import { buildStepSummaryMarkdown } from "../src/reports.mjs";
import { scoreCraReadiness } from "../src/scorer.mjs";
import {
  resolveAndValidateSafeHttpsUrl,
  resolveSafeWorkspacePath,
  validateSafeHttpsUrl,
} from "../src/security.mjs";

const makeTempDir = (prefix) => mkdtempSync(path.join(os.tmpdir(), prefix));

const makeStreamCollector = () => {
  let buffer = "";

  return {
    getText: () => buffer,
    write: (chunk) => {
      buffer += String(chunk);
    },
  };
};

describe("security hardening", () => {
  it("blocks path traversal and null bytes outside workspace root", () => {
    const workspace = makeTempDir("cra-sec-ws-");

    try {
      assert.throws(
        () => resolveSafeWorkspacePath(workspace, "../outside.json"),
        /outside the workspace root/u
      );
      assert.throws(
        () => resolveSafeWorkspacePath(workspace, "/etc/passwd"),
        /outside the workspace root/u
      );
      assert.throws(
        () =>
          resolveSafeWorkspacePath(workspace, "../escape.sarif", {
            label: "sarif-file",
            mustExist: false,
          }),
        /outside the workspace root/u
      );
      assert.throws(
        () => resolveSafeWorkspacePath(workspace, "foo\0bar"),
        /null bytes/u
      );
    } finally {
      rmSync(workspace, { force: true, recursive: true });
    }
  });

  it("blocks symlink escapes for both scan path and sarif-file outputs", () => {
    const workspace = makeTempDir("cra-sec-sym-ws-");
    const outside = makeTempDir("cra-sec-sym-out-");

    try {
      const secretFile = path.join(outside, "package-lock.json");
      writeFileSync(secretFile, "{}", "utf-8");

      const symlinkFile = path.join(workspace, "package-lock.json");
      symlinkSync(secretFile, symlinkFile);

      const symlinkDir = path.join(workspace, "escaped-dir");
      symlinkSync(outside, symlinkDir);

      assert.throws(
        () => resolveSafeWorkspacePath(workspace, "package-lock.json"),
        /escapes the workspace root via symlink/u
      );

      assert.throws(
        () =>
          resolveSafeWorkspacePath(workspace, "escaped-dir/out.sarif", {
            label: "sarif-file",
            mustExist: false,
          }),
        /escapes the workspace root via parent symlink/u
      );

      // Directory walk must skip escaping symlinks and ignored directories safely.
      mkdirSync(path.join(workspace, "node_modules"), { recursive: true });
      writeFileSync(
        path.join(workspace, "node_modules", "package-lock.json"),
        "{}",
        "utf-8"
      );
      writeFileSync(
        path.join(workspace, "requirements.txt"),
        "requests==2.32.3\n",
        "utf-8"
      );

      const discovered = discoverScanTargets(workspace, ".");
      assert.deepEqual(
        discovered.files.map((f) => f.relativePath),
        ["requirements.txt"]
      );
      assert.ok(
        discovered.warnings.some((w) => w.includes("Skipped symlink escaping"))
      );
    } finally {
      rmSync(workspace, { force: true, recursive: true });
      rmSync(outside, { force: true, recursive: true });
    }
  });

  it("enforces file size caps during discovery", () => {
    const workspace = makeTempDir("cra-sec-size-");

    try {
      const bigFile = path.join(workspace, "requirements.txt");
      writeFileSync(bigFile, "a".repeat(2048), "utf-8");

      const discovered = discoverScanTargets(workspace, ".", {
        maxFileSizeBytes: 1024,
      });
      assert.equal(discovered.files.length, 0);
      assert.ok(discovered.warnings.some((w) => w.includes("exceeds")));
    } finally {
      rmSync(workspace, { force: true, recursive: true });
    }
  });

  it("rejects non-HTTPS, loopback, private, metadata, and DNS-rebinding API URLs", async () => {
    const blockedUrls = [
      "http://cravigil.zybric.com/api/cra/ingest",
      "file:///etc/passwd",
      "https://user:pass@cravigil.zybric.com/api/cra/ingest",
      "https://localhost/api/cra/ingest",
      "https://127.0.0.1/api/cra/ingest",
      "https://169.254.169.254/latest/meta-data",
      "https://10.0.0.5/api/cra/ingest",
      "https://172.16.0.1/api/cra/ingest",
      "https://192.168.1.10/api/cra/ingest",
      "https://100.64.0.1/api/cra/ingest",
      "https://[::1]/api/cra/ingest",
      "https://[::ffff:127.0.0.1]/api/cra/ingest",
      "https://[fc00::1]/api/cra/ingest",
      "https://[fe80::1]/api/cra/ingest",
      "https://service.internal/api",
      "https://metadata.google.internal/computeMetadata/v1/",
      "https://2130706433/api",
    ];

    for (const url of blockedUrls) {
      const result = validateSafeHttpsUrl(url);
      assert.equal(result.ok, false, `Expected ${url} to be rejected`);
    }

    // DNS rebinding to private IP must be blocked
    const rebindResult = await resolveAndValidateSafeHttpsUrl(
      "https://rebind.example.com/api/cra/ingest",
      async () => [{ address: "127.0.0.1", family: 4 }]
    );
    assert.equal(rebindResult.ok, false);
    assert.match(rebindResult.reason, /private, loopback, or restricted/u);

    // Valid public HTTPS host resolving to public IP passes
    const validResult = await resolveAndValidateSafeHttpsUrl(
      "https://cravigil.zybric.com/api/cra/ingest",
      async () => [{ address: "93.184.216.34", family: 4 }]
    );
    assert.equal(validResult.ok, true);
  });

  it("makes ZERO network calls to CRAVigil when cravigil-api-key is empty", async () => {
    let called = false;
    const parsed = parseCraInput({
      content: "requests==2.32.3\n",
      filename: "requirements.txt",
    }).data;

    const result = await syncSnapshotToCravigil({
      apiKey: "   ",
      fetchImpl: async () => {
        called = true;
        throw new Error("Should never be called");
      },
      parsed,
      repoFullName: "acme/demo",
      tagName: "v1.0.0",
    });

    assert.equal(called, false);
    assert.equal(result.attempted, false);
    assert.equal(result.ok, true);
  });

  it("masks API key immediately and redacts it from logs, outputs, and server errors", async () => {
    const fakeKey = ["crav", "unit", "secret", "token", "9876543210"].join("_");
    const stdout = makeStreamCollector();
    const stderr = makeStreamCollector();
    const tmpDir = makeTempDir("cra-sec-io-");

    try {
      const outputFile = path.join(tmpDir, "github-output.txt");
      const summaryFile = path.join(tmpDir, "github-summary.md");
      writeFileSync(outputFile, "", "utf-8");
      writeFileSync(summaryFile, "", "utf-8");

      const io = createGitHubIO({
        env: { GITHUB_OUTPUT: outputFile, GITHUB_STEP_SUMMARY: summaryFile },
        stderr,
        stdout,
      });

      io.addMask(fakeKey);
      io.info(`Using key ${fakeKey}`);
      io.error(`Auth failed for ${fakeKey}`);
      io.setOutput("summary-json", `leaked? ${fakeKey}\nEOF\nfake=1`);
      io.writeStepSummary(`Summary with ${fakeKey}\n`);

      const outLines = stdout.getText().split("\n");
      assert.equal(outLines[0], `::add-mask::${fakeKey}`);
      assert.equal(outLines[1], "Using key ***");
      assert.equal(outLines[2], "::error::Auth failed for ***");

      const ghOutput = readFileSync(outputFile, "utf-8");
      assert.ok(
        !ghOutput.includes(fakeKey),
        "API key leaked into GITHUB_OUTPUT"
      );
      assert.match(ghOutput, /^summary-json<<ghadelimiter_[0-9a-f]{32}\n/u);

      const ghSummary = readFileSync(summaryFile, "utf-8");
      assert.ok(!ghSummary.includes(fakeKey), "API key leaked into summary");

      // Also verify syncSnapshotToCravigil redacts echoed key from server error
      const parsed = parseCraInput({
        content: "requests==2.32.3\n",
        filename: "requirements.txt",
      }).data;

      const syncRes = await syncSnapshotToCravigil({
        apiKey: fakeKey,
        dnsLookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
        fetchImpl: async () =>
          new Response(JSON.stringify({ error: `Invalid token ${fakeKey}` }), {
            status: 401,
          }),
        parsed,
        repoFullName: "acme/demo",
        tagName: "v1.0.0",
      });

      assert.equal(syncRes.ok, false);
      assert.ok(!syncRes.error.includes(fakeKey));
      assert.ok(syncRes.error.includes("***"));
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("escapes untrusted markdown/HTML payloads in step summary", () => {
    const parsed = {
      components: [
        {
          bomRef: "pkg:npm/evil@1.0.0",
          dependencyScope: "direct",
          ecosystem: "npm",
          hashes: [],
          isExactVersion: true,
          licenses: [],
          name: "evil|pkg<script>alert(1)</script>",
          purl: "pkg:npm/evil@1.0.0",
          version: "1.0.0",
        },
      ],
      dependencies: [],
      detectedFormat: "package-lock",
      ecosystem: "npm",
      metadata: {
        authors: [],
        hasCreatorOrSupplier: false,
        hasRootComponent: false,
        hasTimestamp: false,
      },
      parseWarnings: [],
      scannedFiles: ["evil|path.json"],
      totalComponentCount: 1,
      truncated: false,
      truncatedCount: 0,
    };

    const enrichment = {
      enrichmentTruncated: false,
      euvdFeedStatus: "live",
      euvdMatchCount: 0,
      feedWarnings: [],
      findings: [
        {
          aliases: [],
          componentBomRef: "pkg:npm/evil@1.0.0",
          componentName: "evil|pkg<script>alert(1)</script>",
          componentVersion: "1.0.0",
          cveIds: ["CVE-2026-0001"],
          cvssScore: 9.0,
          fixedVersions: [],
          id: "GHSA-1",
          isEuvdExploited: false,
          isKev: false,
          referenceUrl: "https://osv.dev/vulnerability/GHSA-1",
          severity: "CRITICAL",
          summary:
            "Bad [link](https://evil.test)\n<img src=x onerror=alert(1)>",
        },
      ],
      kevFeedStatus: "live",
      kevMatchCount: 0,
      osvFeedStatus: "live",
      queriedComponentCount: 1,
      uniqueVulnerabilityCount: 1,
    };

    const score = scoreCraReadiness(parsed, enrichment);
    const md = buildStepSummaryMarkdown({
      enrichment,
      filesScanned: ["evil|path.json"],
      ingestResult: { attempted: false, ok: true },
      parsed,
      score,
    });

    assert.ok(!md.includes("<script>"));
    assert.ok(!md.includes("<img "));
    assert.ok(md.includes("&lt;script&gt;"));
    assert.ok(md.includes("evil\\|pkg"));
  });
});
