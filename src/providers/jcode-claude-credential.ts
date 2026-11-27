import {
  parseTimestampMs,
  readBoundedJsonObject,
  resolveJcodeAuthFilePath,
  type JcodeReadOptions,
} from "../lib/jcode-home.js";
import { usableLiteralSecret } from "../lib/secret.js";
import type { AuthSourceReport } from "../types.js";

export const JCODE_CLAUDE_SOURCE = "jcode:auth.json";

export type JcodeClaudeCredentials = {
  /** Probe use only; never log, render, or cache. */
  accessToken: string;
  plan?: string;
  expiresAt?: number;
};

export type JcodeClaudeCredentialResolution =
  | { status: "available"; credentials: JcodeClaudeCredentials; path: string }
  | {
      status: "expired";
      /** Presence only; refresh token values are never read or retained. */
      refreshable: boolean;
      credentials: JcodeClaudeCredentials;
      path: string;
    }
  | { status: "missing" | "invalid" | "error"; path: string };

export type JcodeClaudeCredentialBroker = {
  resolve(): Promise<JcodeClaudeCredentialResolution>;
  inspect(): Promise<AuthSourceReport>;
};

export function createJcodeClaudeCredentialBroker(
  options: JcodeReadOptions = {},
): JcodeClaudeCredentialBroker {
  const resolve = async (): Promise<JcodeClaudeCredentialResolution> => {
    const path = resolveJcodeAuthFilePath(
      options.environment,
      options.homeDirectory,
      options.platform,
    );
    const read = await readBoundedJsonObject(path, options.readFile);
    if (read.status !== "ok") return { status: read.status, path };
    return parseJcodeClaudeAuthStore(
      read.value,
      path,
      (options.now ?? Date.now)(),
    );
  };

  return {
    resolve,
    inspect: async () => authSourceFromClaudeResolution(await resolve()),
  };
}

export function authSourceFromClaudeResolution(
  resolution: JcodeClaudeCredentialResolution,
): AuthSourceReport {
  if (resolution.status === "available") {
    return {
      source: JCODE_CLAUDE_SOURCE,
      path: resolution.path,
      status: "available",
    };
  }
  if (resolution.status === "missing") {
    return {
      source: JCODE_CLAUDE_SOURCE,
      path: resolution.path,
      status: "missing",
    };
  }
  if (resolution.status === "expired") {
    return {
      source: JCODE_CLAUDE_SOURCE,
      path: resolution.path,
      status: "expired",
      error: resolution.refreshable
        ? "credentials_expired_refreshable"
        : "credentials_expired",
    };
  }
  if (resolution.status === "error") {
    return {
      source: JCODE_CLAUDE_SOURCE,
      path: resolution.path,
      status: "error",
      error: "credential_resolution_failed",
      credentialPresent: true,
    };
  }
  return {
    source: JCODE_CLAUDE_SOURCE,
    path: resolution.path,
    status: "invalid",
    error: "invalid_credential",
    credentialPresent: true,
  };
}

export function parseJcodeClaudeAuthStore(
  raw: Record<string, unknown>,
  path: string,
  now: number = Date.now(),
): JcodeClaudeCredentialResolution {
  const entry = selectActiveClaudeEntry(raw);
  if (!entry) return { status: "invalid", path };

  const accessToken =
    usableLiteralSecret(entry.access) ??
    usableLiteralSecret(entry.access_token) ??
    usableLiteralSecret(entry.accessToken);
  if (accessToken === undefined || accessToken.startsWith("sk-ant-api")) {
    return { status: "invalid", path };
  }

  const rawExpires = entry.expires ?? entry.expires_at ?? entry.expiresAt;
  const expiresAt = parseTimestampMs(rawExpires);
  if (
    rawExpires !== undefined &&
    rawExpires !== null &&
    expiresAt === undefined
  ) {
    return { status: "invalid", path };
  }

  const plan =
    stringValue(entry.subscriptionType) ??
    stringValue(entry.subscription_type) ??
    stringValue(entry.plan);

  const credentials: JcodeClaudeCredentials = {
    accessToken,
    ...(plan !== undefined ? { plan } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  };

  if (expiresAt !== undefined && expiresAt <= now) {
    return {
      status: "expired",
      refreshable:
        Object.hasOwn(entry, "refresh") ||
        Object.hasOwn(entry, "refresh_token") ||
        Object.hasOwn(entry, "refreshToken"),
      credentials,
      path,
    };
  }

  return { status: "available", credentials, path };
}

function selectActiveClaudeEntry(
  raw: Record<string, unknown>,
): Record<string, unknown> | undefined {
  const active =
    stringValue(raw.active_anthropic_account) ??
    stringValue(raw.active_account) ??
    stringValue(raw.activeAccount);

  const arrayAccounts = Array.isArray(raw.anthropic_accounts)
    ? raw.anthropic_accounts
    : Array.isArray(raw.accounts)
      ? raw.accounts
      : undefined;
  if (arrayAccounts) {
    const entries = arrayAccounts
      .map(objectValue)
      .filter((item): item is Record<string, unknown> => item !== undefined);
    if (entries.length === 0) return undefined;
    if (active) {
      const matched = entries.find(
        (entry) =>
          stringValue(entry.label) === active ||
          stringValue(entry.name) === active ||
          stringValue(entry.id) === active ||
          stringValue(entry.email) === active,
      );
      if (matched) return matched;
    }
    return entries[0];
  }

  const mapAccounts =
    objectValue(raw.anthropic_accounts) ?? objectValue(raw.accounts);
  if (mapAccounts) {
    if (active) {
      const matched = objectValue(mapAccounts[active]);
      if (matched) return matched;
    }
    for (const value of Object.values(mapAccounts)) {
      const candidate = objectValue(value);
      if (candidate) return candidate;
    }
    return undefined;
  }

  const claudeAiOauth = objectValue(raw.claudeAiOauth);
  if (claudeAiOauth) return claudeAiOauth;

  if (
    raw.access !== undefined ||
    raw.access_token !== undefined ||
    raw.accessToken !== undefined
  ) {
    return raw;
  }
  return undefined;
}

function objectValue(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  return value as Record<string, unknown>;
}

function stringValue(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0
    ? value.trim()
    : undefined;
}
