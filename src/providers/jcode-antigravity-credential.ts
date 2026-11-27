import {
  readJcodeAntigravityOAuth,
  type JcodeOAuthCredentials,
  type JcodeOAuthResolution,
  type JcodeReadOptions,
} from "../lib/jcode-home.js";
import { providerFetch, readBoundedResponseBody } from "../lib/http.js";
import { redactSecret } from "../lib/secret.js";
import {
  clampPercent,
  nowIso,
  parseEpochOrIso,
  percentRemaining,
  retryAfterToIso,
} from "../lib/time.js";
import type { AuthSourceReport, ProviderQuota, QuotaWindow } from "../types.js";

export const JCODE_ANTIGRAVITY_SOURCE = "jcode:antigravity";
export const JCODE_ANTIGRAVITY_NOT_CONFIGURED =
  "Jcode Antigravity OAuth is not configured";

export const ANTIGRAVITY_CLOUDCODE_ENDPOINTS = [
  "https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels",
  "https://cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels",
] as const;

const REQUEST_TIMEOUT_MS = 15_000;
const USER_AGENT = "antigravity/1.15.8";

export class JcodeAntigravityAuthRejectedError extends Error {
  readonly status: number;

  constructor(status: number) {
    super(`Antigravity OAuth rejected (${status})`);
    this.status = status;
  }
}

export class JcodeAntigravityRateLimitError extends Error {
  readonly retryAfter?: string;

  constructor(retryAfter?: string) {
    super("Antigravity quota rate limited");
    this.retryAfter = retryAfter;
  }
}

export class JcodeAntigravityMalformedError extends Error {
  constructor(message: string) {
    super(message);
  }
}

export class JcodeAntigravityRequestError extends Error {
  constructor(message: string) {
    super(message);
  }
}

export type JcodeAntigravityQuotaResult = {
  account?: ProviderQuota["account"];
  windows: QuotaWindow[];
  refreshedAt: string;
};

export type JcodeAntigravityBroker = {
  resolve(): Promise<JcodeOAuthResolution>;
  inspect(): Promise<AuthSourceReport>;
  fetchQuota(
    credentials: JcodeOAuthCredentials,
  ): Promise<JcodeAntigravityQuotaResult>;
};

export type JcodeAntigravityBrokerOptions = JcodeReadOptions & {
  fetch?: typeof providerFetch;
  endpoints?: readonly string[];
  timeoutMs?: number;
};

export function createJcodeAntigravityBroker(
  options: JcodeAntigravityBrokerOptions = {},
): JcodeAntigravityBroker {
  const fetchImpl = options.fetch ?? providerFetch;
  const endpoints = options.endpoints ?? ANTIGRAVITY_CLOUDCODE_ENDPOINTS;
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;

  return {
    resolve: () => readJcodeAntigravityOAuth(options),
    inspect: async () => {
      const resolution = await readJcodeAntigravityOAuth(options);
      return authSourceFromResolution(resolution);
    },
    fetchQuota: (credentials) =>
      fetchJcodeAntigravityQuota(credentials, {
        fetch: fetchImpl,
        endpoints,
        timeoutMs,
      }),
  };
}

export function authSourceFromResolution(
  resolution: JcodeOAuthResolution,
): AuthSourceReport {
  if (resolution.status === "available") {
    return {
      source: JCODE_ANTIGRAVITY_SOURCE,
      path: resolution.path,
      status: "available",
    };
  }
  if (resolution.status === "missing") {
    return {
      source: JCODE_ANTIGRAVITY_SOURCE,
      path: resolution.path,
      status: "missing",
    };
  }
  if (resolution.status === "expired") {
    return {
      source: JCODE_ANTIGRAVITY_SOURCE,
      path: resolution.path,
      status: "expired",
      error: resolution.refreshable
        ? "credentials_expired_refreshable"
        : "credentials_expired",
    };
  }
  if (resolution.status === "error") {
    return {
      source: JCODE_ANTIGRAVITY_SOURCE,
      path: resolution.path,
      status: "error",
      error: "credential_resolution_failed",
      credentialPresent: true,
    };
  }
  return {
    source: JCODE_ANTIGRAVITY_SOURCE,
    path: resolution.path,
    status: "invalid",
    error: "invalid_credential",
    credentialPresent: true,
  };
}

export async function fetchJcodeAntigravityQuota(
  credentials: JcodeOAuthCredentials,
  options: {
    fetch?: typeof providerFetch;
    endpoints?: readonly string[];
    timeoutMs?: number;
  } = {},
): Promise<JcodeAntigravityQuotaResult> {
  const fetchImpl = options.fetch ?? providerFetch;
  const endpoints = options.endpoints ?? ANTIGRAVITY_CLOUDCODE_ENDPOINTS;
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const body = JSON.stringify(
    credentials.projectId ? { project: credentials.projectId } : {},
  );

  let lastError: Error | undefined;
  for (const endpoint of endpoints) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(endpoint, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${credentials.accessToken}`,
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent": USER_AGENT,
        },
        body,
        credentials: "omit",
        redirect: "manual",
        signal: controller.signal,
      });

      if (response.status === 401 || response.status === 403) {
        throw new JcodeAntigravityAuthRejectedError(response.status);
      }
      if (response.status === 429) {
        throw new JcodeAntigravityRateLimitError(
          retryAfterToIso(response.headers.get("retry-after")),
        );
      }
      if (!response.ok) {
        lastError = new JcodeAntigravityRequestError(
          `Antigravity OAuth API error (${response.status})`,
        );
        if (response.status >= 500) continue;
        throw lastError;
      }

      const rawBytes = await readBoundedResponseBody(
        response,
        controller.signal,
        (code) => new JcodeAntigravityRequestError(code),
      );
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder().decode(rawBytes));
      } catch {
        throw new JcodeAntigravityMalformedError(
          "Antigravity OAuth API returned invalid JSON",
        );
      }

      const windows = normalizeJcodeAntigravityModels(parsed);
      if (windows.length === 0) {
        throw new JcodeAntigravityMalformedError(
          "Antigravity OAuth API returned no quota windows",
        );
      }

      return {
        account: credentials.email
          ? { email: credentials.email, identityStatus: "unverified" }
          : undefined,
        windows,
        refreshedAt: nowIso(),
      };
    } catch (error) {
      if (
        error instanceof JcodeAntigravityAuthRejectedError ||
        error instanceof JcodeAntigravityRateLimitError ||
        error instanceof JcodeAntigravityMalformedError
      ) {
        throw error;
      }
      const message =
        error instanceof Error
          ? redactSecret(error.message, credentials.accessToken)
          : "Antigravity OAuth request failed";
      lastError =
        error instanceof JcodeAntigravityRequestError
          ? error
          : new JcodeAntigravityRequestError(message);
    } finally {
      clearTimeout(timer);
    }
  }

  throw (
    lastError ??
    new JcodeAntigravityRequestError("Antigravity OAuth request failed")
  );
}

/**
 * Normalize Cloud Code Assist `fetchAvailableModels` response into per-model
 * `QuotaWindow` entries. Internal autocomplete models that carry neither a
 * display name nor a reset timestamp are omitted; no cycle length or group
 * bound is invented beyond what the vendor returns.
 */
export function normalizeJcodeAntigravityModels(raw: unknown): QuotaWindow[] {
  const root = objectValue(raw);
  const models = objectValue(root?.models);
  if (!models) return [];

  const windows: QuotaWindow[] = [];
  for (const [modelId, rawModel] of Object.entries(models)) {
    const model = objectValue(rawModel);
    if (!model) continue;
    const quotaInfo = objectValue(model.quotaInfo ?? model.quota_info);
    if (!quotaInfo) continue;

    const displayName =
      stringValue(model.displayName) ?? stringValue(model.display_name);
    const resetsAt =
      parseEpochOrIso(quotaInfo.resetTime) ??
      parseEpochOrIso(quotaInfo.reset_time);
    if (!displayName && !resetsAt) continue;

    const remaining = remainingFraction(quotaInfo);
    if (remaining === undefined && !resetsAt) continue;

    const slug = slugify(modelId);
    if (!slug) continue;

    const window: QuotaWindow = {
      id: `model:${slug}`,
      label: displayName ?? modelId,
      kind: "model",
      ...(resetsAt ? { resetsAt } : {}),
    };
    if (remaining !== undefined) {
      const percentUsed = clampPercent((1 - clampFraction(remaining)) * 100);
      window.percentUsed = percentUsed;
      window.percentRemaining = percentRemaining(percentUsed);
    }
    windows.push(window);
  }

  return windows.sort((left, right) => left.id.localeCompare(right.id));
}

function remainingFraction(
  quotaInfo: Record<string, unknown>,
): number | undefined {
  const value = quotaInfo.remainingFraction ?? quotaInfo.remaining_fraction;
  return typeof value === "number" && Number.isFinite(value)
    ? value
    : undefined;
}

function clampFraction(value: number): number {
  return Math.max(0, Math.min(1, value));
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

function slugify(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}
