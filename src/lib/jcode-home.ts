import { openSync, readSync, closeSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { readBoundedFile } from "./fs.js";
import { traceInput } from "./input-trace.js";
import { usableLiteralSecret } from "./secret.js";

export const JCODE_HOME_ENV = "JCODE_HOME";

const MAX_JCODE_FILE_BYTES = 64 * 1024;
const MINIMUM_MILLISECOND_EPOCH = 1_000_000_000_000;

export type JcodeHomeEnvironment = {
  readonly HOME?: string | undefined;
  readonly USERPROFILE?: string | undefined;
  readonly JCODE_HOME?: string | undefined;
  readonly XDG_CONFIG_HOME?: string | undefined;
  readonly APPDATA?: string | undefined;
  readonly [key: string]: string | undefined;
};

export type JcodeOAuthCredentials = {
  /** Probe use only; never log, render, or cache. */
  accessToken: string;
  expiresAtMs?: number;
  email?: string;
  projectId?: string;
};

export type JcodeOAuthResolution =
  | { status: "available"; credentials: JcodeOAuthCredentials; path: string }
  | {
      status: "expired";
      /** Presence of a refresh token only; its value is never read or retained. */
      refreshable: boolean;
      credentials: JcodeOAuthCredentials;
      path: string;
    }
  | { status: "missing" | "invalid" | "error"; path: string };

export type JcodeOpenAiUsageCounters = {
  requests: number;
  input: number;
  output: number;
  cached: number;
  knownUsd: number;
  unpricedRequests: number;
  incompleteRequests: number;
};

export type JcodeOpenAiAccountUsage = {
  label: string;
  firstRecorded?: number;
  lifetime: JcodeOpenAiUsageCounters;
  days: Record<string, JcodeOpenAiUsageCounters>;
};

export type JcodeOpenAiUsageResolution =
  | {
      status: "available";
      path: string;
      accounts: Record<string, JcodeOpenAiAccountUsage>;
    }
  | { status: "missing" | "invalid" | "error"; path: string };

export type JcodeEnvSecretResolution =
  | { status: "available"; key: string; path: string }
  | { status: "missing" | "invalid" | "error"; path: string };

export type JcodeReadOptions = {
  environment?: JcodeHomeEnvironment;
  homeDirectory?: () => string;
  platform?: NodeJS.Platform;
  readFile?: (path: string, maxBytes: number) => Promise<Buffer>;
  now?: () => number;
};

/**
 * Resolve Jcode's data/state home directory (`$JCODE_HOME`, defaulting to
 * `~/.jcode`). Supports `~` expansion consistently with `resolvePiAgentDirectory`.
 */
export function resolveJcodeHome(
  environment: JcodeHomeEnvironment = process.env,
  homeDirectory: () => string = homedir,
  platform: NodeJS.Platform = process.platform,
): string {
  const home = () => resolveHome(environment, homeDirectory, platform);
  const configured = nonempty(environment.JCODE_HOME);
  if (configured === undefined) {
    return join(home(), ".jcode");
  }
  return expandTilde(configured, home, platform);
}

/**
 * Resolve Jcode's configuration directory (`$XDG_CONFIG_HOME/jcode`,
 * `%APPDATA%\jcode` on Windows, else `~/.config/jcode`), where Jcode stores
 * provider API-key `.env` files.
 */
export function resolveJcodeConfigDirectory(
  environment: JcodeHomeEnvironment = process.env,
  homeDirectory: () => string = homedir,
  platform: NodeJS.Platform = process.platform,
): string {
  const home = () => resolveHome(environment, homeDirectory, platform);
  if (platform === "win32") {
    const appData = nonempty(environment.APPDATA);
    if (appData !== undefined) return join(appData, "jcode");
  } else {
    const xdg = nonempty(environment.XDG_CONFIG_HOME);
    if (xdg !== undefined)
      return join(expandTilde(xdg, home, platform), "jcode");
  }
  return join(home(), ".config", "jcode");
}

export function resolveJcodeAntigravityOAuthFilePath(
  environment: JcodeHomeEnvironment = process.env,
  homeDirectory: () => string = homedir,
  platform: NodeJS.Platform = process.platform,
): string {
  return join(
    resolveJcodeHome(environment, homeDirectory, platform),
    "antigravity_oauth.json",
  );
}

export function resolveJcodeGeminiOAuthFilePath(
  environment: JcodeHomeEnvironment = process.env,
  homeDirectory: () => string = homedir,
  platform: NodeJS.Platform = process.platform,
): string {
  return join(
    resolveJcodeHome(environment, homeDirectory, platform),
    "gemini_oauth.json",
  );
}

export function resolveJcodeAuthFilePath(
  environment: JcodeHomeEnvironment = process.env,
  homeDirectory: () => string = homedir,
  platform: NodeJS.Platform = process.platform,
): string {
  return join(
    resolveJcodeHome(environment, homeDirectory, platform),
    "auth.json",
  );
}

export function resolveJcodeOpenAiAuthFilePath(
  environment: JcodeHomeEnvironment = process.env,
  homeDirectory: () => string = homedir,
  platform: NodeJS.Platform = process.platform,
): string {
  return join(
    resolveJcodeHome(environment, homeDirectory, platform),
    "openai-auth.json",
  );
}

export function resolveJcodeOpenAiUsageFilePath(
  environment: JcodeHomeEnvironment = process.env,
  homeDirectory: () => string = homedir,
  platform: NodeJS.Platform = process.platform,
): string {
  return join(
    resolveJcodeHome(environment, homeDirectory, platform),
    "openai_oauth_usage.json",
  );
}

export function resolveJcodeEnvFilePath(
  fileName: string,
  environment: JcodeHomeEnvironment = process.env,
  homeDirectory: () => string = homedir,
  platform: NodeJS.Platform = process.platform,
): string {
  return join(
    resolveJcodeConfigDirectory(environment, homeDirectory, platform),
    fileName,
  );
}

export function parseJcodeOAuthRecord(
  raw: unknown,
  path: string,
  now: number = Date.now(),
): JcodeOAuthResolution {
  const record = objectValue(raw);
  if (!record) return { status: "invalid", path };

  const accessToken =
    usableLiteralSecret(record.access_token) ??
    usableLiteralSecret(record.access);
  if (accessToken === undefined) return { status: "invalid", path };

  const rawExpires = record.expires_at ?? record.expires;
  const expiresAtMs = parseTimestampMs(rawExpires);
  if (
    rawExpires !== undefined &&
    rawExpires !== null &&
    expiresAtMs === undefined
  ) {
    return { status: "invalid", path };
  }

  const email = nonemptyString(record.email);
  const projectId =
    nonemptyString(record.project_id) ?? nonemptyString(record.projectId);
  const credentials: JcodeOAuthCredentials = {
    accessToken,
    ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
    ...(email !== undefined ? { email } : {}),
    ...(projectId !== undefined ? { projectId } : {}),
  };

  if (expiresAtMs !== undefined && expiresAtMs <= now) {
    return {
      status: "expired",
      refreshable:
        Object.hasOwn(record, "refresh_token") ||
        Object.hasOwn(record, "refresh"),
      credentials,
      path,
    };
  }
  return { status: "available", credentials, path };
}

export async function readJcodeOAuthFile(
  path: string,
  options: Pick<JcodeReadOptions, "readFile" | "now"> = {},
): Promise<JcodeOAuthResolution> {
  const read = await readBoundedJsonObject(
    path,
    options.readFile ?? readBoundedFile,
  );
  if (read.status !== "ok") return { status: read.status, path };
  return parseJcodeOAuthRecord(read.value, path, (options.now ?? Date.now)());
}

export async function readJcodeAntigravityOAuth(
  options: JcodeReadOptions = {},
): Promise<JcodeOAuthResolution> {
  const path = resolveJcodeAntigravityOAuthFilePath(
    options.environment,
    options.homeDirectory,
    options.platform,
  );
  return readJcodeOAuthFile(path, options);
}

export async function readJcodeGeminiOAuth(
  options: JcodeReadOptions = {},
): Promise<JcodeOAuthResolution> {
  const path = resolveJcodeGeminiOAuthFilePath(
    options.environment,
    options.homeDirectory,
    options.platform,
  );
  return readJcodeOAuthFile(path, options);
}

export function parseJcodeOpenAiUsage(
  raw: unknown,
  path: string,
): JcodeOpenAiUsageResolution {
  const root = objectValue(raw);
  if (!root) return { status: "invalid", path };
  const rawAccounts = objectValue(root.accounts);
  if (!rawAccounts) return { status: "invalid", path };

  const accounts: Record<string, JcodeOpenAiAccountUsage> = {};
  for (const [label, rawEntry] of Object.entries(rawAccounts)) {
    const entry = objectValue(rawEntry);
    if (!entry) return { status: "invalid", path };
    const lifetime = parseUsageCounters(entry.lifetime);
    if (!lifetime) return { status: "invalid", path };

    const rawDays = entry.days === undefined ? {} : objectValue(entry.days);
    if (!rawDays) return { status: "invalid", path };
    const days: Record<string, JcodeOpenAiUsageCounters> = {};
    for (const [day, rawCounters] of Object.entries(rawDays)) {
      const counters = parseUsageCounters(rawCounters);
      if (!counters) return { status: "invalid", path };
      days[day] = counters;
    }

    const firstRecorded = finiteNonnegativeNumber(entry.first_recorded);
    if (
      entry.first_recorded !== undefined &&
      entry.first_recorded !== null &&
      firstRecorded === undefined
    ) {
      return { status: "invalid", path };
    }

    accounts[label] = {
      label,
      ...(firstRecorded !== undefined ? { firstRecorded } : {}),
      lifetime,
      days,
    };
  }

  return { status: "available", path, accounts };
}

export async function readJcodeOpenAiUsage(
  options: JcodeReadOptions = {},
): Promise<JcodeOpenAiUsageResolution> {
  const path = resolveJcodeOpenAiUsageFilePath(
    options.environment,
    options.homeDirectory,
    options.platform,
  );
  const read = await readBoundedJsonObject(
    path,
    options.readFile ?? readBoundedFile,
  );
  if (read.status !== "ok") return { status: read.status, path };
  return parseJcodeOpenAiUsage(read.value, path);
}

export function parseJcodeEnvSecret(
  contents: string,
  keyNames: readonly string[],
  path: string,
): JcodeEnvSecretResolution {
  const wanted = new Set(keyNames);
  for (const rawLine of contents.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith("#")) continue;
    const stripped = line.startsWith("export ")
      ? line.slice("export ".length).trimStart()
      : line;
    const equalsIndex = stripped.indexOf("=");
    if (equalsIndex <= 0) continue;
    const name = stripped.slice(0, equalsIndex).trim();
    if (!wanted.has(name)) continue;
    const rawValue = unquoteEnvValue(stripped.slice(equalsIndex + 1).trim());
    const key = usableLiteralSecret(rawValue);
    if (key !== undefined) return { status: "available", key, path };
  }
  return { status: "invalid", path };
}

export async function readJcodeEnvFileSecret(
  path: string,
  keyNames: readonly string[],
  readFile: (
    path: string,
    maxBytes: number,
  ) => Promise<Buffer> = readBoundedFile,
): Promise<JcodeEnvSecretResolution> {
  let contents: Buffer;
  try {
    contents = await readFile(path, MAX_JCODE_FILE_BYTES);
  } catch (error) {
    return errorCode(error) === "ENOENT"
      ? { status: "missing", path }
      : { status: "error", path };
  }
  if (contents.byteLength > MAX_JCODE_FILE_BYTES) {
    return { status: "invalid", path };
  }
  return parseJcodeEnvSecret(contents.toString("utf8"), keyNames, path);
}

export function readJcodeEnvFileSecretSync(
  path: string,
  keyNames: readonly string[],
): JcodeEnvSecretResolution {
  traceInput(path);
  let fd: number;
  try {
    fd = openSync(path, "r");
  } catch (error) {
    return errorCode(error) === "ENOENT"
      ? { status: "missing", path }
      : { status: "error", path };
  }
  try {
    const buffer = new Uint8Array(MAX_JCODE_FILE_BYTES + 1);
    let offset = 0;
    while (offset < buffer.byteLength) {
      const bytesRead = readSync(
        fd,
        buffer,
        offset,
        buffer.byteLength - offset,
        null,
      );
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset > MAX_JCODE_FILE_BYTES) {
      return { status: "invalid", path };
    }
    return parseJcodeEnvSecret(
      Buffer.from(buffer.buffer, buffer.byteOffset, offset).toString("utf8"),
      keyNames,
      path,
    );
  } catch {
    return { status: "error", path };
  } finally {
    closeSync(fd);
  }
}

export type BoundedJsonObjectRead =
  | { status: "ok"; value: Record<string, unknown> }
  | { status: "missing" | "invalid" | "error" };

export async function readBoundedJsonObject(
  path: string,
  readFile: (
    path: string,
    maxBytes: number,
  ) => Promise<Buffer> = readBoundedFile,
): Promise<BoundedJsonObjectRead> {
  let contents: Buffer;
  try {
    contents = await readFile(path, MAX_JCODE_FILE_BYTES);
  } catch (error) {
    return errorCode(error) === "ENOENT"
      ? { status: "missing" }
      : { status: "error" };
  }
  if (contents.byteLength > MAX_JCODE_FILE_BYTES) {
    return { status: "invalid" };
  }
  try {
    const parsed: unknown = JSON.parse(contents.toString("utf8"));
    const value = objectValue(parsed);
    return value ? { status: "ok", value } : { status: "invalid" };
  } catch {
    return { status: "invalid" };
  }
}

export function parseTimestampMs(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    return value >= MINIMUM_MILLISECOND_EPOCH ? value : value * 1_000;
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const numeric = Number(value.trim());
    if (Number.isFinite(numeric) && numeric > 0) {
      return numeric >= MINIMUM_MILLISECOND_EPOCH ? numeric : numeric * 1_000;
    }
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return undefined;
}

function parseUsageCounters(
  raw: unknown,
): JcodeOpenAiUsageCounters | undefined {
  const obj = objectValue(raw);
  if (!obj) return undefined;
  const requests = finiteNonnegativeNumber(obj.requests);
  const input = finiteNonnegativeNumber(obj.input);
  const output = finiteNonnegativeNumber(obj.output);
  const cached = finiteNonnegativeNumber(obj.cached);
  const knownUsd = finiteNonnegativeNumber(obj.known_usd);
  const unpricedRequests = finiteNonnegativeNumber(obj.unpriced_requests);
  const incompleteRequests = finiteNonnegativeNumber(obj.incomplete_requests);
  if (
    requests === undefined ||
    input === undefined ||
    output === undefined ||
    cached === undefined ||
    knownUsd === undefined ||
    unpricedRequests === undefined ||
    incompleteRequests === undefined
  ) {
    return undefined;
  }
  return {
    requests,
    input,
    output,
    cached,
    knownUsd,
    unpricedRequests,
    incompleteRequests,
  };
}

function resolveHome(
  environment: JcodeHomeEnvironment,
  homeDirectory: () => string,
  platform: NodeJS.Platform,
): string {
  if (platform === "win32") {
    return (
      nonempty(environment.USERPROFILE) ??
      nonempty(environment.HOME) ??
      homeDirectory()
    );
  }
  return nonempty(environment.HOME) ?? homeDirectory();
}

function expandTilde(
  value: string,
  home: () => string,
  platform: NodeJS.Platform,
): string {
  if (value === "~") return home();
  if (
    value.startsWith("~/") ||
    (platform === "win32" && value.startsWith("~\\"))
  ) {
    return join(home(), value.slice(2));
  }
  return value;
}

function unquoteEnvValue(value: string): string {
  if (
    value.length >= 2 &&
    ((value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'")))
  ) {
    return value.slice(1, -1);
  }
  return value;
}

function objectValue(value: unknown): Record<string, unknown> | undefined {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  return value as Record<string, unknown>;
}

function nonempty(value: string | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function nonemptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0
    ? value.trim()
    : undefined;
}

function finiteNonnegativeNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? value
    : undefined;
}

function errorCode(error: unknown): string | undefined {
  return error !== null &&
    typeof error === "object" &&
    "code" in error &&
    typeof error.code === "string"
    ? error.code
    : undefined;
}
