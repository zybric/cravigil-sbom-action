import { randomBytes } from "node:crypto";
import { appendFileSync } from "node:fs";

import { escapeGitHubCommandValue, redactSecret } from "./utils.mjs";

export const readActionInput = (name, env = process.env) => {
  const key = `INPUT_${name.replaceAll(" ", "_").toUpperCase()}`;

  return (env[key] ?? "").trim();
};

export const createGitHubIO = ({
  env = process.env,
  stderr = process.stderr,
  stdout = process.stdout,
} = {}) => {
  const secrets = [];

  const sanitize = (text) => {
    let output = String(text ?? "");

    for (const secret of secrets) {
      output = redactSecret(output, secret);
    }

    return output;
  };

  const addMask = (secret) => {
    if (typeof secret !== "string" || secret.length === 0) {
      return;
    }

    secrets.push(secret);

    for (const line of secret.split(/\r?\n/u)) {
      if (line.length > 0) {
        stdout.write(`::add-mask::${escapeGitHubCommandValue(line)}\n`);
      }
    }
  };

  const info = (message) => {
    stdout.write(`${sanitize(message)}\n`);
  };

  const notice = (message) => {
    stdout.write(`::notice::${escapeGitHubCommandValue(sanitize(message))}\n`);
  };

  const warning = (message) => {
    stdout.write(`::warning::${escapeGitHubCommandValue(sanitize(message))}\n`);
  };

  const error = (message) => {
    stdout.write(`::error::${escapeGitHubCommandValue(sanitize(message))}\n`);
  };

  const setOutput = (name, value) => {
    const safeValue = sanitize(String(value ?? ""));
    const outputFile = env.GITHUB_OUTPUT;

    if (!outputFile) {
      return;
    }

    let delimiter = `ghadelimiter_${randomBytes(16).toString("hex")}`;

    while (safeValue.includes(delimiter)) {
      delimiter = `ghadelimiter_${randomBytes(16).toString("hex")}`;
    }

    appendFileSync(
      outputFile,
      `${name}<<${delimiter}\n${safeValue}\n${delimiter}\n`,
      "utf-8"
    );
  };

  const writeStepSummary = (markdown) => {
    const summaryFile = env.GITHUB_STEP_SUMMARY;

    if (!summaryFile) {
      return;
    }

    appendFileSync(summaryFile, sanitize(markdown), "utf-8");
  };

  const logStderr = (message) => {
    stderr.write(`${sanitize(message)}\n`);
  };

  return {
    addMask,
    error,
    info,
    logStderr,
    notice,
    sanitize,
    setOutput,
    warning,
    writeStepSummary,
  };
};
