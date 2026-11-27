import {
  parseTimestampMs,
  readBoundedJsonObject,
  resolveJcodeOpenAiAuthFilePath,
  type JcodeReadOptions,
} from "../lib/jcode-home.js";
import { usableLiteralSecret } from "../lib/secret.js";
import type { AuthSourceReport } from "../types.js";

export const JCODE_CODEX_SOURCE = "jcode:openai-auth";

export type JcodeCodexCredentials = {
  /** Probe use only; never log, render, or cache. */
  accessToken: string;
  accountId?: string;
  expiresAtMs?: number;
};

export type JcodeCodexCredentialResolution =
  | { status: "available"; credentials: JcodeCodexCredentials; path: string }
  | {
      status: "expired";
      /** Presence only; refresh token values are never read or retained. */
      refreshable: boolean;
      credentials: JcodeCodexCredentials;
      path: string;
    }
  | { status: "missing" | "invalid" | "unsupported" | "error"; path: string };

export type JcodeCodexCredentialBroker = {
  resolve(): Promise<JcodeCodexCredentialResolution>;
  inspect(): Promise<AuthSourceReport>;
};

export function createJcodeCodexCredentialBroker(
  options: JcodeReadOptions = {},
): JcodeCodexCredentialBroker {
  const resolve = async (): Promise<JcodeCodexCredentialResolution> => {
    const path = resolveJcodeOpenAiAuthFilePath(
      options.environment,
      options.homeDirectory,
      options.platform,
    );
    const read = await readBoundedJsonObject(path, options.readFile);
    if (read.status !== "ok") return { status: read.status, path };
    return parseJcodeOpenAiAuthStore(
      read.value,
      path,
      (options.now ?? Date.now)(),
    );
  };

  return {
    resolve,
    inspect: async () => authSourceFromCodexResolution(await resolve()),
  };
}

export function authSourceFromCodexResolution(
  resolution: JcodeCodexCredentialResolution,
): AuthSourceReport {
  if (resolution.status === "available") {
    return {
      source: JCODE_CODEX_SOURCE,
      path: resolution.path,
      status: "available",
    };
  }
  if (resolution.status === "missing") {
    return {
      source: JCODE_CODEX_SOURCE,
      path: resolution.path,
      status: "missing",
    };
  }
  if (resolution.status === "expired") {
    return {
      source: JCODE_CODEX_SOURCE,
      path: resolution.path,
      status: "expired",
      error: resolution.refreshable
        ? "credentials_expired_refreshable"
        : "credentials_expired",
    };
  }
  if (resolution.status === "unsupported") {
    return {
      source: JCODE_CODEX_SOURCE,
      path: resolution.path,
      status: "invalid",
      error: "unsupported_credential_type",
      credentialPresent: true,
    };
  }
  if (resolution.status === "error") {
    return {
      source: JCODE_CODEX_SOURCE,
      path: resolution.path,
      status: "error",
      error: "credential_resolution_failed",
      credentialPresent: true,
    };
  }
  return {
    source: JCODE_CODEX_SOURCE,
    path: resolution.path,
    status: "invalid",
    error: "invalid_credential",
    credentialPresent: true,
  };
}

export function parseJcodeOpenAiAuthStore(
  raw: Record<string, unknown>,
  path: string,
  now: number = Date.now(),
): JcodeCodexCredentialResolution {
  const entry = selectActiveOpenAiEntry(raw);
  if (!entry) {
    // Reject API-key-only stores explicitly rather than treating them as OAuth.
    if (
      typeof raw.OPENAI_API_KEY === "string" ||
      stringValue(raw.type)?.toLowerCase() === "api_key"
    ) {
      return { status: "unsupported", path };
    }
    return { status: "invalid", path };
  }

  const type = stringValue(entry.type)?.toLowerCase();
  if (type === "api_key") return { status: "unsupported", path };

  const tokenContainer = objectValue(entry.tokens) ?? entry;
  const accessToken =
    usableLiteralSecret(tokenContainer.access_token) ??
    usableLiteralSecret(tokenContainer.access);
  if (accessToken === undefined) {
    return { status: "invalid", path };
  }

  const rawExpires =
    tokenContainer.expires_at ??
    tokenContainer.expires ??
    entry.expires_at ??
    entry.expires;
  const explicitExpiresAtMs = parseTimestampMs(rawExpires);
  if (
    rawExpires !== undefined &&
    rawExpires !== null &&
    explicitExpiresAtMs === undefined
  ) {
    return { status: "invalid", path };
  }

  const jwtClaims = decodeJwtPayload(accessToken);
  const jwtExpiresAtMs =
    typeof jwtClaims?.exp === "number" && Number.isFinite(jwtClaims.exp)
      ? jwtClaims.exp * 1_000
      : undefined;
  const expiresAtMs = explicitExpiresAtMs ?? jwtExpiresAtMs;

  const accountId =
    stringValue(tokenContainer.account_id) ??
    stringValue(tokenContainer.accountId) ??
    stringValue(entry.account_id) ??
    stringValue(entry.accountId) ??
    jwtAccountId(jwtClaims);

  const credentials: JcodeCodexCredentials = {
    accessToken,
    ...(accountId !== undefined ? { accountId } : {}),
    ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
  };

  if (expiresAtMs !== undefined && expiresAtMs <= now) {
    return {
      status: "expired",
      refreshable: hasRefreshKey(tokenContainer) || hasRefreshKey(entry),
      credentials,
      path,
    };
  }

  return { status: "available", credentials, path };
}

function selectActiveOpenAiEntry(
  raw: Record<string, unknown>,
): Record<string, unknown> | undefined {
  const active =
    stringValue(raw.active_account) ?? stringValue(raw.activeAccount);

  if (Array.isArray(raw.accounts)) {
    const entries = raw.accounts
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

  const accountsMap = objectValue(raw.accounts);
  if (accountsMap) {
    if (active) {
      const matched = objectValue(accountsMap[active]);
      if (matched) return matched;
    }
    for (const value of Object.values(accountsMap)) {
      const candidate = objectValue(value);
      if (candidate) return candidate;
    }
    return undefined;
  }

  if (
    objectValue(raw.tokens) !== undefined ||
    raw.access_token !== undefined ||
    raw.access !== undefined
  ) {
    return raw;
  }
  return undefined;
}

function hasRefreshKey(record: Record<string, unknown>): boolean {
  return (
    Object.hasOwn(record, "refresh_token") || Object.hasOwn(record, "refresh")
  );
}

function decodeJwtPayload(token: string): Record<string, unknown> | undefined {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) return undefined;
  try {
    const decoded = Buffer.from(parts[1], "base64url").toString("utf8");
    return objectValue(JSON.parse(decoded));
  } catch {
    return undefined;
  }
}

function jwtAccountId(
  claims: Record<string, unknown> | undefined,
): string | undefined {
  const auth = objectValue(claims?.["https://api.openai.com/auth"]);
  return (
    stringValue(auth?.chatgpt_account_id) ?? stringValue(claims?.account_id)
  );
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
