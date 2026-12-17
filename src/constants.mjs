export const ACTION_NAME = "CRAVigil EU CRA SBOM & KEV Check";
export const ACTION_VERSION = "1.1.0";

export const DEFAULT_CRAVIGIL_API_URL =
  "https://cravigil.zybric.com/api/cra/ingest";
export const CRAVIGIL_HOME_URL = "https://cravigil.zybric.com";
export const CRAVIGIL_CHECKER_URL = "https://cravigil.zybric.com/check";
export const CRAVIGIL_PRICING_URL = "https://cravigil.zybric.com/pricing";

export const CISA_KEV_FEED_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const ENISA_EUVD_EXPLOITED_URL =
  "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities";
export const OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch";
export const OSV_VULN_DETAIL_BASE_URL = "https://api.osv.dev/v1/vulns";

export const MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024;
export const MAX_FILE_LINES = 250_000;
export const MAX_SCANNED_FILES = 50;
export const MAX_WALK_ENTRIES = 10_000;
export const MAX_WALK_DEPTH = 12;
export const MAX_SCAN_COMPONENTS = 500;
export const MAX_INGEST_CONTENT_CHARS = 1_900_000;

export const FEED_TIMEOUT_MS = 10_000;
export const INGEST_TIMEOUT_MS = 15_000;
export const OSV_BATCH_SIZE = 100;
export const MAX_VULN_DETAIL_FETCHES = 40;
export const MAX_VULN_DETAIL_CONCURRENCY = 10;

export const IGNORED_DIRECTORY_NAMES = new Set([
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

export const STRONG_HASH_ALGORITHMS = new Set([
  "SHA-256",
  "SHA-384",
  "SHA-512",
]);

export const GRADE_RANK = Object.freeze({
  A: 5,
  B: 4,
  C: 3,
  D: 2,
  F: 1,
});

export const SEVERITY_ORDER = Object.freeze({
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  UNKNOWN: 4,
});

export const OSV_ECOSYSTEM_NAMES = Object.freeze({
  cargo: "crates.io",
  golang: "Go",
  maven: "Maven",
  npm: "npm",
  nuget: "NuGet",
  pypi: "PyPI",
  rubygems: "RubyGems",
});

export const PURL_TYPE_TO_ECOSYSTEM = Object.freeze({
  cargo: "cargo",
  gem: "rubygems",
  golang: "golang",
  maven: "maven",
  npm: "npm",
  nuget: "nuget",
  pypi: "pypi",
});

export const HASH_ALG_MAP = Object.freeze({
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

export const NATIVE_INGEST_FORMATS = new Set([
  "package-lock",
  "pnpm-lock",
  "cargo-lock",
  "go-mod",
  "requirements-txt",
  "cyclonedx",
]);
