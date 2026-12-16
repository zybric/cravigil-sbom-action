import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { runAction } from "../dist/index.mjs";

const DIST_ENTRY_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "dist",
  "index.mjs"
);

const SAMPLE_SHA256 = "b".repeat(64);

const parseGithubOutputs = (rawText) => {
  const outputs = {};
  const lines = rawText.split("\n");
  let i = 0;

  while (i < lines.length) {
    const header = lines[i];
    const markerIdx = header.indexOf("<<");

    if (markerIdx === -1) {
      i += 1;
      continue;
    }

    const name = header.slice(0, markerIdx);
    const delimiter = header.slice(markerIdx + 2);
    const valueLines = [];
    i += 1;

    while (i < lines.length && lines[i] !== delimiter) {
      valueLines.push(lines[i]);
      i += 1;
    }

    outputs[name] = valueLines.join("\n");
    i += 1;
  }

  return outputs;
};

const makeCollector = () => {
  let text = "";

  return {
    getText: () => text,
    write: (chunk) => {
      text += String(chunk);
    },
  };
};

describe("built dist/index.mjs end-to-end execution", () => {
  it("passes on a clean CycloneDX 1.5 SBOM, writes SARIF, summary, and all 9 outputs with zero CRAVigil calls", async () => {
    const workspace = mkdtempSync(path.join(os.tmpdir(), "cra-e2e-clean-"));

    try {
      const outputFile = path.join(workspace, ".gh-output");
      const summaryFile = path.join(workspace, ".gh-summary.md");
      writeFileSync(outputFile, "", "utf-8");
      writeFileSync(summaryFile, "", "utf-8");
      writeFileSync(
        path.join(workspace, "bom.cdx.json"),
        JSON.stringify({
          bomFormat: "CycloneDX",
          components: [
            {
              "bom-ref": "pkg:npm/zod@3.23.8",
              hashes: [{ alg: "SHA-256", content: SAMPLE_SHA256 }],
              licenses: [{ license: { id: "MIT" } }],
              name: "zod",
              purl: "pkg:npm/zod@3.23.8",
              type: "library",
              version: "3.23.8",
            },
          ],
          dependencies: [
            { dependsOn: ["pkg:npm/zod@3.23.8"], ref: "root:app@1.0.0" },
          ],
          metadata: {
            component: {
              "bom-ref": "root:app@1.0.0",
              name: "clean-app",
              type: "application",
              version: "1.0.0",
            },
            supplier: { name: "Acme EU" },
            timestamp: "2026-03-01T10:00:00Z",
          },
          specVersion: "1.5",
          version: 1,
        }),
        "utf-8"
      );

      const requestedUrls = [];
      const fetchImpl = async (url) => {
        const href = String(url);
        requestedUrls.push(href);

        if (href.includes("known_exploited_vulnerabilities.json")) {
          return new Response(
            JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2024-00001" }] }),
            { status: 200 }
          );
        }

        if (href.includes("exploitedvulnerabilities")) {
          return new Response(
            JSON.stringify([
              { aliases: "CVE-2024-00002", id: "EUVD-2024-0002" },
            ]),
            { status: 200 }
          );
        }

        if (href.includes("/v1/querybatch")) {
          return new Response(JSON.stringify({ results: [{}] }), {
            status: 200,
          });
        }

        throw new Error(`Unexpected request: ${href}`);
      };

      const stdout = makeCollector();
      const stderr = makeCollector();

      const res = await runAction({
        cwd: workspace,
        env: {
          GITHUB_OUTPUT: outputFile,
          GITHUB_STEP_SUMMARY: summaryFile,
          GITHUB_WORKSPACE: workspace,
          "INPUT_BSI-MIN-GRADE": "A",
          "INPUT_FAIL-ON-KEV": "true",
          INPUT_PATH: ".",
          "INPUT_SARIF-FILE": "reports/cra.sarif",
        },
        fetchImpl,
        stderr,
        stdout,
      });

      assert.equal(res.exitCode, 0);
      assert.ok(
        requestedUrls.every((u) => !u.includes("zybric.com")),
        "Must not contact zybric.com when cravigil-api-key is empty"
      );

      const outputs = parseGithubOutputs(readFileSync(outputFile, "utf-8"));
      assert.equal(outputs.grade, "A");
      assert.equal(outputs["bsi-score"], "100");
      assert.equal(outputs["components-count"], "1");
      assert.equal(outputs["kev-count"], "0");
      assert.equal(outputs["euvd-count"], "0");
      assert.equal(outputs["osv-count"], "0");
      assert.equal(outputs["files-scanned"], "bom.cdx.json");
      assert.equal(outputs["sarif-path"], "reports/cra.sarif");

      const summaryJson = JSON.parse(outputs["summary-json"]);
      assert.equal(summaryJson.grade, "A");
      assert.equal(summaryJson.sync.skipped, true);

      const sarif = JSON.parse(
        readFileSync(path.join(workspace, "reports/cra.sarif"), "utf-8")
      );
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.runs[0].results.length, 0);

      const summaryMd = readFileSync(summaryFile, "utf-8");
      assert.match(summaryMd, /CRAVigil EU CRA SBOM & KEV Check/u);
      assert.match(summaryMd, /\*\*A\*\* \(100\/100\)/u);
    } finally {
      rmSync(workspace, { force: true, recursive: true });
    }
  });

  it("fails on CISA KEV match when fail-on-kev is true, and passes when fail-on-kev is false", async () => {
    const workspace = mkdtempSync(path.join(os.tmpdir(), "cra-e2e-kev-"));

    try {
      writeFileSync(
        path.join(workspace, "requirements.txt"),
        `requests==2.31.0 --hash=sha256:${SAMPLE_SHA256}\n`,
        "utf-8"
      );

      const fetchImpl = async (url) => {
        const href = String(url);

        if (href.includes("known_exploited_vulnerabilities.json")) {
          return new Response(
            JSON.stringify({
              vulnerabilities: [
                {
                  cveID: "CVE-2024-77777",
                  dateAdded: "2024-08-01",
                  dueDate: "2024-08-22",
                  requiredAction: "Upgrade requests",
                },
              ],
            }),
            { status: 200 }
          );
        }

        if (href.includes("exploitedvulnerabilities")) {
          return new Response(
            JSON.stringify([
              { aliases: "CVE-2024-11111", id: "EUVD-2024-1111" },
            ]),
            { status: 200 }
          );
        }

        if (href.includes("/v1/querybatch")) {
          return new Response(
            JSON.stringify({ results: [{ vulns: [{ id: "GHSA-kev-demo" }] }] }),
            { status: 200 }
          );
        }

        if (href.includes("/v1/vulns/GHSA-kev-demo")) {
          return new Response(
            JSON.stringify({
              aliases: ["CVE-2024-77777"],
              id: "GHSA-kev-demo",
              severity: [{ score: "9.1", type: "CVSS_V3" }],
              summary: "Demo KEV issue",
            }),
            { status: 200 }
          );
        }

        throw new Error(`Unexpected URL: ${href}`);
      };

      const failRes = await runAction({
        cwd: workspace,
        env: {
          GITHUB_WORKSPACE: workspace,
          "INPUT_FAIL-ON-KEV": "true",
          INPUT_PATH: "requirements.txt",
        },
        fetchImpl,
        stderr: makeCollector(),
        stdout: makeCollector(),
      });
      assert.equal(failRes.exitCode, 1);
      assert.equal(failRes.enrichment.kevMatchCount, 1);

      const passRes = await runAction({
        cwd: workspace,
        env: {
          GITHUB_WORKSPACE: workspace,
          "INPUT_FAIL-ON-KEV": "false",
          INPUT_PATH: "requirements.txt",
        },
        fetchImpl,
        stderr: makeCollector(),
        stdout: makeCollector(),
      });
      assert.equal(passRes.exitCode, 0);
    } finally {
      rmSync(workspace, { force: true, recursive: true });
    }
  });

  it("syncs optionally to CRAVigil when cravigil-api-key is provided and never leaks the key", async () => {
    const workspace = mkdtempSync(path.join(os.tmpdir(), "cra-e2e-sync-"));

    try {
      const outputFile = path.join(workspace, ".gh-output");
      const summaryFile = path.join(workspace, ".gh-summary.md");
      writeFileSync(outputFile, "", "utf-8");
      writeFileSync(summaryFile, "", "utf-8");
      writeFileSync(
        path.join(workspace, "go.mod"),
        "module example.com/svc\n\nrequire golang.org/x/net v0.29.0\n",
        "utf-8"
      );

      const fakeKey = ["crav", "e2e", "masked", "secret999"].join("_");
      let ingestCalled = false;

      const fetchImpl = async (url, init) => {
        const href = String(url);

        if (href.includes("known_exploited_vulnerabilities.json")) {
          return new Response(
            JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2024-00001" }] }),
            { status: 200 }
          );
        }

        if (href.includes("exploitedvulnerabilities")) {
          return new Response(
            JSON.stringify([
              { aliases: "CVE-2024-00002", id: "EUVD-2024-0002" },
            ]),
            { status: 200 }
          );
        }

        if (href.includes("/v1/querybatch")) {
          return new Response(JSON.stringify({ results: [{}] }), {
            status: 200,
          });
        }

        if (href === "https://cravigil.zybric.com/api/cra/ingest") {
          ingestCalled = true;
          assert.equal(init.headers.Authorization, `Bearer ${fakeKey}`);

          return new Response(
            JSON.stringify({
              ok: true,
              releaseCreated: true,
              releaseSbomId: "rel_e2e_123",
            }),
            { status: 201 }
          );
        }

        throw new Error(`Unexpected URL: ${href}`);
      };

      const stdout = makeCollector();
      const stderr = makeCollector();

      const res = await runAction({
        cwd: workspace,
        dnsLookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
        env: {
          GITHUB_OUTPUT: outputFile,
          GITHUB_REF_NAME: "v1.4.0",
          GITHUB_REPOSITORY: "acme-eu/svc",
          GITHUB_SHA: "abcdef1234567890",
          GITHUB_STEP_SUMMARY: summaryFile,
          GITHUB_WORKSPACE: workspace,
          "INPUT_CRAVIGIL-API-KEY": fakeKey,
          "INPUT_FAIL-ON-KEV": "true",
          INPUT_PATH: "go.mod",
        },
        fetchImpl,
        stderr,
        stdout,
      });

      assert.equal(res.exitCode, 0);
      assert.equal(ingestCalled, true);

      // Verify key was masked first and never leaked anywhere else
      const outText = stdout.getText();
      const firstLine = outText.split("\n")[0];
      assert.equal(firstLine, `::add-mask::${fakeKey}`);
      const restOfStdout = outText.slice(firstLine.length + 1);
      assert.ok(!restOfStdout.includes(fakeKey));
      assert.ok(!stderr.getText().includes(fakeKey));
      assert.ok(!readFileSync(outputFile, "utf-8").includes(fakeKey));
      assert.ok(!readFileSync(summaryFile, "utf-8").includes(fakeKey));
    } finally {
      rmSync(workspace, { force: true, recursive: true });
    }
  });

  it("fails on ENISA EUVD exploited match, bsi-min-grade threshold, invalid API URL, and path traversal", async () => {
    const workspace = mkdtempSync(path.join(os.tmpdir(), "cra-e2e-gates-"));

    try {
      writeFileSync(
        path.join(workspace, "requirements.txt"),
        "requests==2.31.0\n",
        "utf-8"
      );

      // 1. ENISA EUVD exploited match fails when fail-on-kev is true
      const euvdFetch = async (url) => {
        const href = String(url);

        if (href.includes("known_exploited_vulnerabilities.json")) {
          return new Response(
            JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2024-00001" }] }),
            { status: 200 }
          );
        }

        if (href.includes("exploitedvulnerabilities")) {
          return new Response(
            JSON.stringify([
              {
                aliases: "CVE-2024-66666",
                baseScore: 9.0,
                id: "EUVD-2024-66666",
              },
            ]),
            { status: 200 }
          );
        }

        if (href.includes("/v1/querybatch")) {
          return new Response(
            JSON.stringify({
              results: [{ vulns: [{ id: "GHSA-euvd-only" }] }],
            }),
            { status: 200 }
          );
        }

        if (href.includes("/v1/vulns/GHSA-euvd-only")) {
          return new Response(
            JSON.stringify({
              aliases: ["CVE-2024-66666"],
              id: "GHSA-euvd-only",
              severity: [{ score: "9.0", type: "CVSS_V3" }],
              summary: "Exploited in EU EUVD",
            }),
            { status: 200 }
          );
        }

        throw new Error(`Unexpected URL: ${href}`);
      };

      const euvdRes = await runAction({
        cwd: workspace,
        env: {
          GITHUB_WORKSPACE: workspace,
          "INPUT_FAIL-ON-KEV": "true",
          INPUT_PATH: "requirements.txt",
        },
        fetchImpl: euvdFetch,
        stderr: makeCollector(),
        stdout: makeCollector(),
      });
      assert.equal(euvdRes.exitCode, 1);
      assert.equal(euvdRes.enrichment.euvdMatchCount, 1);

      // 2. bsi-min-grade threshold failure on raw lockfile (grade < B)
      const cleanFetch = async (url) => {
        const href = String(url);

        if (href.includes("known_exploited_vulnerabilities.json")) {
          return new Response(
            JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2024-00001" }] }),
            { status: 200 }
          );
        }

        if (href.includes("exploitedvulnerabilities")) {
          return new Response(
            JSON.stringify([
              { aliases: "CVE-2024-00002", id: "EUVD-2024-0002" },
            ]),
            { status: 200 }
          );
        }

        if (href.includes("/v1/querybatch")) {
          return new Response(JSON.stringify({ results: [{}] }), {
            status: 200,
          });
        }

        throw new Error(`Unexpected URL: ${href}`);
      };

      const gradeFail = await runAction({
        cwd: workspace,
        env: {
          GITHUB_WORKSPACE: workspace,
          "INPUT_BSI-MIN-GRADE": "B",
          "INPUT_FAIL-ON-KEV": "true",
          INPUT_PATH: "requirements.txt",
        },
        fetchImpl: cleanFetch,
        stderr: makeCollector(),
        stdout: makeCollector(),
      });
      assert.equal(gradeFail.exitCode, 1);
      assert.ok(
        gradeFail.failureReasons.some((r) =>
          r.includes("below required minimum grade B")
        )
      );

      // 3. SSRF/non-HTTPS cravigil-api-url rejected before any ingest call
      const ssrfFail = await runAction({
        cwd: workspace,
        env: {
          GITHUB_REF_NAME: "v1.0.0",
          GITHUB_REPOSITORY: "acme/app",
          GITHUB_WORKSPACE: workspace,
          "INPUT_CRAVIGIL-API-KEY": ["crav", "ssrf", "test", "key"].join("_"),
          "INPUT_CRAVIGIL-API-URL": "http://127.0.0.1:8080/ingest",
          INPUT_PATH: "requirements.txt",
        },
        fetchImpl: cleanFetch,
        stderr: makeCollector(),
        stdout: makeCollector(),
      });
      assert.equal(ssrfFail.exitCode, 1);
      assert.ok(
        ssrfFail.failureReasons.some((r) => r.includes("https: protocol"))
      );

      // 4. Path traversal rejected cleanly
      const travFail = await runAction({
        cwd: workspace,
        env: {
          GITHUB_WORKSPACE: workspace,
          INPUT_PATH: "../outside.json",
        },
        fetchImpl: cleanFetch,
        stderr: makeCollector(),
        stdout: makeCollector(),
      });
      assert.equal(travFail.exitCode, 1);
      assert.ok(
        travFail.failureReasons.some((r) =>
          r.includes("outside the workspace root")
        )
      );
    } finally {
      rmSync(workspace, { force: true, recursive: true });
    }
  });

  it("executes directly when spawned as a standalone Node subprocess (GitHub Actions runner mode)", () => {
    const workspace = mkdtempSync(path.join(os.tmpdir(), "cra-e2e-cli-"));

    try {
      const proc = spawnSync(process.execPath, [DIST_ENTRY_PATH], {
        cwd: workspace,
        encoding: "utf-8",
        env: {
          ...process.env,
          GITHUB_WORKSPACE: workspace,
          INPUT_PATH: "../outside.json",
        },
      });

      assert.equal(proc.status, 1);
      assert.match(proc.stdout, /::error::Security error:/u);
    } finally {
      rmSync(workspace, { force: true, recursive: true });
    }
  });
});
