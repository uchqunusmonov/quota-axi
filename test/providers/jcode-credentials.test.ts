import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { authCommand, quotaCommand } from "../../src/commands.js";
import { writeCachedProviders, readCachedProvider } from "../../src/cache.js";
import {
  fetchQuotaWithRuntime,
  inspectAuthWithRuntime,
  type AgyProbeRuntime,
} from "../../src/providers/agy.js";
import { createCodexAdapter } from "../../src/providers/codex.js";
import {
  createDeepSeekAdapter,
  DEEPSEEK_JCODE_SOURCE,
  resolveDeepSeekCredentials,
} from "../../src/providers/deepseek.js";
import {
  ANTIGRAVITY_CLOUDCODE_ENDPOINTS,
  createJcodeAntigravityBroker,
  fetchJcodeAntigravityQuota,
  JCODE_ANTIGRAVITY_SOURCE,
  JcodeAntigravityAuthRejectedError,
  JcodeAntigravityMalformedError,
  JcodeAntigravityRateLimitError,
  normalizeJcodeAntigravityModels,
} from "../../src/providers/jcode-antigravity-credential.js";
import {
  authSourceFromClaudeResolution,
  JCODE_CLAUDE_SOURCE,
  parseJcodeClaudeAuthStore,
} from "../../src/providers/jcode-claude-credential.js";
import {
  authSourceFromCodexResolution,
  createJcodeCodexCredentialBroker,
  JCODE_CODEX_SOURCE,
  parseJcodeOpenAiAuthStore,
} from "../../src/providers/jcode-codex-credential.js";
import {
  createOpenRouterAdapter,
  OPENROUTER_JCODE_SOURCE,
  resolveOpenRouterCredentials,
} from "../../src/providers/openrouter.js";
import type { AuthResponse, QuotaAxiResponse } from "../../src/types.js";

const tempDirs: string[] = [];

function createTempDir(prefix = "quota-axi-jcode-test-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(
    JSON.stringify({ alg: "none", typ: "JWT" }),
  ).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

function absentAgyRuntime(
  jcodeAntigravity: AgyProbeRuntime["jcodeAntigravity"],
): AgyProbeRuntime {
  return {
    platform: "linux",
    listProcesses: async () => [],
    listListeningPorts: async () => [],
    findCommandPath: async () => undefined,
    execFileText: async () => "",
    requestJson: async () => ({}),
    jcodeAntigravity,
  };
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.resetModules();
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Jcode Antigravity credential & provider fallback", () => {
  it("normalizes Cloud Code Assist fetchAvailableModels into sorted model windows", () => {
    const windows = normalizeJcodeAntigravityModels({
      models: {
        "gemini-4-neon-high": {
          displayName: "Gemini 4 Neon (High)",
          quotaInfo: {
            remainingFraction: 0.87,
            resetTime: "2026-11-27T11:00:00Z",
          },
        },
        "claude-opus-5-5-high": {
          display_name: "Claude Opus 5.5 (High)",
          quota_info: {
            remaining_fraction: 1,
            reset_time: "2026-11-27T11:30:00Z",
          },
        },
        "internal-autocomplete": {
          quotaInfo: {
            remainingFraction: 0.5,
          },
        },
      },
    });

    expect(windows).toEqual([
      {
        id: "model:claude_opus_5_5_high",
        label: "Claude Opus 5.5 (High)",
        kind: "model",
        resetsAt: "2026-11-27T11:30:00.000Z",
        percentUsed: 0,
        percentRemaining: 100,
      },
      {
        id: "model:gemini_4_neon_high",
        label: "Gemini 4 Neon (High)",
        kind: "model",
        resetsAt: "2026-11-27T11:00:00.000Z",
        percentUsed: 13,
        percentRemaining: 87,
      },
    ]);
  });

  it("retries secondary Cloud Code Assist endpoint on 5xx and redacts tokens from errors", async () => {
    const token = "synthetic-antigravity-secret-token";
    const calls: string[] = [];
    const fetchMock = vi.fn(async (input: string | URL | Request) => {
      const url = String(input);
      calls.push(url);
      if (url === ANTIGRAVITY_CLOUDCODE_ENDPOINTS[0]) {
        return new Response("server error", { status: 503 });
      }
      return new Response(
        JSON.stringify({
          models: {
            "gemini-4-neon-high": {
              displayName: "Gemini 4 Neon (High)",
              quotaInfo: {
                remainingFraction: 0.6,
                resetTime: "2030-01-01T00:00:00Z",
              },
            },
          },
        }),
        { status: 200 },
      );
    });

    const quota = await fetchJcodeAntigravityQuota(
      { accessToken: token, email: "u@example.com", projectId: "proj-1" },
      { fetch: fetchMock as unknown as typeof fetch },
    );

    expect(calls).toEqual([...ANTIGRAVITY_CLOUDCODE_ENDPOINTS]);
    expect(quota.account).toEqual({
      email: "u@example.com",
      identityStatus: "unverified",
    });
    expect(quota.windows).toHaveLength(1);
    expect(quota.windows[0]?.percentRemaining).toBe(60);

    await expect(
      fetchJcodeAntigravityQuota(
        { accessToken: token },
        {
          fetch: vi.fn(async () => {
            throw new Error(`failed with ${token}`);
          }) as unknown as typeof fetch,
          endpoints: [ANTIGRAVITY_CLOUDCODE_ENDPOINTS[0]],
        },
      ),
    ).rejects.toThrow("failed with [redacted]");
  });

  it("classifies 401/403, 429 Retry-After, and malformed payloads", async () => {
    await expect(
      fetchJcodeAntigravityQuota(
        { accessToken: "synthetic-token" },
        {
          fetch: vi.fn(
            async () => new Response(null, { status: 401 }),
          ) as unknown as typeof fetch,
          endpoints: [ANTIGRAVITY_CLOUDCODE_ENDPOINTS[0]],
        },
      ),
    ).rejects.toBeInstanceOf(JcodeAntigravityAuthRejectedError);

    await expect(
      fetchJcodeAntigravityQuota(
        { accessToken: "synthetic-token" },
        {
          fetch: vi.fn(
            async () =>
              new Response(null, {
                status: 429,
                headers: { "retry-after": "120" },
              }),
          ) as unknown as typeof fetch,
          endpoints: [ANTIGRAVITY_CLOUDCODE_ENDPOINTS[0]],
        },
      ),
    ).rejects.toBeInstanceOf(JcodeAntigravityRateLimitError);

    await expect(
      fetchJcodeAntigravityQuota(
        { accessToken: "synthetic-token" },
        {
          fetch: vi.fn(
            async () =>
              new Response(JSON.stringify({ models: {} }), { status: 200 }),
          ) as unknown as typeof fetch,
          endpoints: [ANTIGRAVITY_CLOUDCODE_ENDPOINTS[0]],
        },
      ),
    ).rejects.toBeInstanceOf(JcodeAntigravityMalformedError);
  });

  it("falls back to jcode:antigravity in agy provider and reports auth status cleanly", async () => {
    const jcodeHome = createTempDir();
    const token = "synthetic-jcode-agy-token-do-not-print";
    writeFileSync(
      join(jcodeHome, "antigravity_oauth.json"),
      JSON.stringify({
        access_token: token,
        refresh_token: "synthetic-refresh-token",
        expires_at: Date.now() + 3_600_000,
        email: "dev@example.com",
        project_id: "proj-abc",
      }),
    );

    const broker = createJcodeAntigravityBroker({
      environment: { JCODE_HOME: jcodeHome },
      fetch: vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              models: {
                "gemini-3-flash": {
                  displayName: "Gemini 3 Flash",
                  quotaInfo: {
                    remainingFraction: 0.75,
                    resetTime: "2030-01-01T00:00:00Z",
                  },
                },
              },
            }),
            { status: 200 },
          ),
      ) as unknown as typeof fetch,
    });
    const runtime = absentAgyRuntime(broker);

    const auth = await inspectAuthWithRuntime(runtime);
    expect(auth.sources).toEqual([
      { source: "loopback", status: "missing" },
      {
        source: JCODE_ANTIGRAVITY_SOURCE,
        path: join(jcodeHome, "antigravity_oauth.json"),
        status: "available",
      },
    ]);

    const quota = await fetchQuotaWithRuntime(runtime);
    expect(quota.source).toBe("oauth");
    expect(quota.state.status).toBe("fresh");
    expect(quota.attempts).toContainEqual({
      source: JCODE_ANTIGRAVITY_SOURCE,
      status: "success",
    });
    expect(quota.windows).toMatchObject([
      {
        id: "model:gemini_3_flash",
        label: "Gemini 3 Flash",
        percentUsed: 25,
        percentRemaining: 75,
      },
    ]);
    expect(JSON.stringify(quota)).not.toContain(token);
    expect(JSON.stringify(quota)).not.toContain("synthetic-refresh-token");
  });

  it("treats rejected expired refreshable Jcode Antigravity OAuth as soft expiry and preserves stale cache", async () => {
    const jcodeHome = createTempDir();
    writeCachedProviders([
      {
        provider: "agy",
        label: "Antigravity",
        source: "oauth",
        windows: [
          {
            id: "model:gemini_3_flash",
            label: "Gemini 3 Flash",
            kind: "model",
            percentUsed: 20,
            percentRemaining: 80,
            resetsAt: "2035-01-01T00:00:00.000Z",
          },
        ],
        state: {
          status: "fresh",
          stale: false,
          refreshedAt: new Date().toISOString(),
          sourcesTried: [JCODE_ANTIGRAVITY_SOURCE],
        },
      },
    ]);
    writeFileSync(
      join(jcodeHome, "antigravity_oauth.json"),
      JSON.stringify({
        access_token: "synthetic-expired-agy-token",
        refresh_token: "synthetic-refresh-token",
        expires_at: Date.now() - 60_000,
      }),
    );

    const broker = createJcodeAntigravityBroker({
      environment: { JCODE_HOME: jcodeHome },
      fetch: vi.fn(
        async () => new Response(null, { status: 401 }),
      ) as unknown as typeof fetch,
    });
    const result = await fetchQuotaWithRuntime(absentAgyRuntime(broker));
    expect(result.state.status).toBe("stale");
    expect(result.state.authStatus).toBe("expired_refreshable");
    expect(readCachedProvider("agy")).toBeDefined();
  });

  it("retires stale cache on definitive 401 for non-refreshable Jcode Antigravity OAuth", async () => {
    const jcodeHome = createTempDir();
    writeCachedProviders([
      {
        provider: "agy",
        label: "Antigravity",
        source: "oauth",
        windows: [
          {
            id: "model:gemini_3_flash",
            label: "Gemini 3 Flash",
            kind: "model",
            percentUsed: 20,
            percentRemaining: 80,
            resetsAt: "2035-01-01T00:00:00.000Z",
          },
        ],
        state: {
          status: "fresh",
          stale: false,
          refreshedAt: new Date().toISOString(),
          sourcesTried: [JCODE_ANTIGRAVITY_SOURCE],
        },
      },
    ]);
    writeFileSync(
      join(jcodeHome, "antigravity_oauth.json"),
      JSON.stringify({
        access_token: "synthetic-revoked-agy-token",
        expires_at: Date.now() + 60_000,
      }),
    );

    const broker = createJcodeAntigravityBroker({
      environment: { JCODE_HOME: jcodeHome },
      fetch: vi.fn(
        async () => new Response(null, { status: 401 }),
      ) as unknown as typeof fetch,
    });
    const result = await fetchQuotaWithRuntime(absentAgyRuntime(broker));
    expect(result.state.status).toBe("auth_required");
    expect(result.state.authStatus).toBe("unusable");
    expect(readCachedProvider("agy")).toBeUndefined();
  });
});

describe("Jcode Claude credential parsing and fallback", () => {
  it("selects the active account from anthropic_accounts and rejects API keys", () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const parsed = parseJcodeClaudeAuthStore(
      {
        active_anthropic_account: "work",
        anthropic_accounts: [
          {
            label: "personal",
            access: "sk-ant-oat01-personal",
            expires: now + 60_000,
          },
          {
            label: "work",
            access: "sk-ant-oat01-work",
            refresh: "sk-ant-ort01-secret",
            expires: now + 120_000,
            subscriptionType: "max",
          },
        ],
      },
      "/jcode/auth.json",
      now,
    );

    expect(parsed).toEqual({
      status: "available",
      path: "/jcode/auth.json",
      credentials: {
        accessToken: "sk-ant-oat01-work",
        plan: "max",
        expiresAt: now + 120_000,
      },
    });
    expect(JSON.stringify(parsed)).not.toContain("sk-ant-ort01-secret");

    expect(
      parseJcodeClaudeAuthStore(
        { access: "sk-ant-api03-direct-key" },
        "/jcode/auth.json",
        now,
      ),
    ).toEqual({ status: "invalid", path: "/jcode/auth.json" });

    const expired = parseJcodeClaudeAuthStore(
      {
        accounts: {
          default: {
            access_token: "sk-ant-oat01-expired",
            refresh_token: "sk-ant-ort01-hidden",
            expires_at: now - 10_000,
          },
        },
      },
      "/jcode/auth.json",
      now,
    );
    expect(expired).toMatchObject({
      status: "expired",
      refreshable: true,
    });
    expect(authSourceFromClaudeResolution(expired)).toEqual({
      source: JCODE_CLAUDE_SOURCE,
      path: "/jcode/auth.json",
      status: "expired",
      error: "credentials_expired_refreshable",
    });
    expect(JSON.stringify(expired)).not.toContain("sk-ant-ort01-hidden");
  });

  it("falls back to jcode:auth.json when Claude Code credentials are absent and skips it when CLAUDE_CONFIG_DIR is set", async () => {
    const home = createTempDir();
    const jcodeHome = join(home, "jcode-home");
    mkdirSync(jcodeHome, { recursive: true });
    const token = "sk-ant-oat01-jcode-synthetic";
    writeFileSync(
      join(jcodeHome, "auth.json"),
      JSON.stringify({
        active_anthropic_account: "primary",
        anthropic_accounts: [
          {
            label: "primary",
            access: token,
            expires: Date.now() + 3_600_000,
          },
        ],
      }),
    );

    vi.stubEnv("HOME", home);
    vi.stubEnv("USERPROFILE", home);
    vi.stubEnv("JCODE_HOME", jcodeHome);
    vi.stubEnv("CLAUDE_CONFIG_DIR", "");
    vi.stubEnv("CLAUDE_CODE_OAUTH_TOKEN", "");
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request) =>
        String(input).endsWith("/api/oauth/usage")
          ? new Response(
              JSON.stringify({
                five_hour: {
                  utilization: 25,
                  resets_at: "2030-01-01T05:00:00Z",
                },
              }),
              { status: 200 },
            )
          : new Response(
              JSON.stringify({ account: { uuid: "jcode-claude-acct-1" } }),
              { status: 200 },
            ),
      ),
    );

    const { fetchQuota, inspectAuth } =
      await import("../../src/providers/claude.js");
    const auth = await inspectAuth({
      allowKeychainPrompt: false,
      refreshCredentials: false,
    });
    expect(auth.sources).toContainEqual({
      source: JCODE_CLAUDE_SOURCE,
      path: join(jcodeHome, "auth.json"),
      status: "available",
    });

    const quota = await fetchQuota({
      allowKeychainPrompt: false,
      refreshCredentials: false,
    });
    expect(quota.state.status).toBe("fresh");
    expect(quota.attempts).toContainEqual({
      source: JCODE_CLAUDE_SOURCE,
      status: "success",
    });
    expect(JSON.stringify(quota)).not.toContain(token);

    // Explicit CLAUDE_CONFIG_DIR must not consult Jcode auth.json
    const customProfile = join(home, "custom-claude-profile");
    mkdirSync(customProfile, { recursive: true });
    vi.stubEnv("CLAUDE_CONFIG_DIR", customProfile);
    const scopedAuth = await inspectAuth({
      allowKeychainPrompt: false,
      refreshCredentials: false,
    });
    expect(
      scopedAuth.sources.some((s) => s.source === JCODE_CLAUDE_SOURCE),
    ).toBe(false);
  });
});

describe("Jcode Codex credential parsing and fallback", () => {
  it("parses accounts/tokens/JWT claims, checks refresh presence only, and rejects API keys", () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const jwt = makeFakeJwt({
      exp: Math.floor((now + 3_600_000) / 1000),
      "https://api.openai.com/auth": { chatgpt_account_id: "acct-jwt-123" },
    });

    const parsed = parseJcodeOpenAiAuthStore(
      {
        active_account: "team",
        accounts: {
          personal: { tokens: { access_token: "other" } },
          team: {
            tokens: {
              access_token: jwt,
              refresh_token: "synthetic-codex-refresh",
            },
          },
        },
      },
      "/jcode/openai-auth.json",
      now,
    );
    expect(parsed).toEqual({
      status: "available",
      path: "/jcode/openai-auth.json",
      credentials: {
        accessToken: jwt,
        accountId: "acct-jwt-123",
        expiresAtMs: Math.floor((now + 3_600_000) / 1000) * 1000,
      },
    });
    expect(JSON.stringify(parsed)).not.toContain("synthetic-codex-refresh");

    const unsupported = parseJcodeOpenAiAuthStore(
      { OPENAI_API_KEY: "sk-openai-direct" },
      "/jcode/openai-auth.json",
      now,
    );
    expect(unsupported).toEqual({
      status: "unsupported",
      path: "/jcode/openai-auth.json",
    });
    expect(authSourceFromCodexResolution(unsupported)).toEqual({
      source: JCODE_CODEX_SOURCE,
      path: "/jcode/openai-auth.json",
      status: "invalid",
      error: "unsupported_credential_type",
      credentialPresent: true,
    });
  });

  it("falls back to jcode:openai-auth in Codex adapter and exposes it in inspectAuth", async () => {
    const dir = createTempDir();
    const codexHome = join(dir, "codex-home");
    const piDir = join(dir, "pi-agent");
    const jcodeHome = join(dir, "jcode-home");
    mkdirSync(codexHome, { recursive: true });
    mkdirSync(piDir, { recursive: true });
    mkdirSync(jcodeHome, { recursive: true });

    const jwt = makeFakeJwt({
      exp: Math.floor((Date.now() + 3_600_000) / 1000),
      "https://api.openai.com/auth": { chatgpt_account_id: "acct-jcode-codex" },
    });
    writeFileSync(
      join(jcodeHome, "openai-auth.json"),
      JSON.stringify({
        access_token: jwt,
        refresh_token: "synthetic-codex-refresh-secret",
      }),
    );

    vi.stubEnv("CODEX_HOME", codexHome);
    vi.stubEnv("PI_CODING_AGENT_DIR", piDir);
    vi.stubEnv("JCODE_HOME", jcodeHome);
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              plan_type: "plus",
              rate_limit: {
                primary_window: {
                  used_percent: 30,
                  limit_window_seconds: 18_000,
                  reset_at: Math.floor(Date.now() / 1000) + 10_000,
                },
              },
            }),
            { status: 200 },
          ),
      ),
    );

    const adapter = createCodexAdapter({
      jcodeCodexBroker: createJcodeCodexCredentialBroker({
        environment: { JCODE_HOME: jcodeHome },
      }),
    });

    const auth = await adapter.inspectAuth({
      allowKeychainPrompt: false,
      refreshCredentials: false,
    });
    expect(auth.sources).toContainEqual({
      source: JCODE_CODEX_SOURCE,
      path: join(jcodeHome, "openai-auth.json"),
      status: "available",
    });

    const quota = await adapter.fetchQuota({
      allowKeychainPrompt: false,
      refreshCredentials: false,
    });
    expect(quota.state.status).toBe("fresh");
    expect(quota.attempts).toContainEqual({
      source: JCODE_CODEX_SOURCE,
      status: "success",
    });
    expect(quota.windows).toMatchObject([
      { id: "five_hour", percentUsed: 30, percentRemaining: 70 },
    ]);
    expect(JSON.stringify(quota)).not.toContain(jwt);
    expect(JSON.stringify(quota)).not.toContain(
      "synthetic-codex-refresh-secret",
    );
  });
});

describe("Jcode DeepSeek, OpenRouter, and CLI integration", () => {
  it("falls back to jcode:deepseek.env and jcode:openrouter.env", async () => {
    const dir = createTempDir();
    const jcodeCfg = join(dir, "jcode");
    mkdirSync(jcodeCfg, { recursive: true });
    const deepseekKey = "sk-deepseek-jcode-synthetic";
    const openrouterKey = "sk-or-jcode-synthetic";
    writeFileSync(
      join(jcodeCfg, "deepseek.env"),
      `export DEEPSEEK_API_KEY="${deepseekKey}"\n`,
    );
    writeFileSync(
      join(jcodeCfg, "openrouter.env"),
      `OPENROUTER_API_KEY=${openrouterKey}\n`,
    );

    const env = { XDG_CONFIG_HOME: dir };
    const deepseekAdapter = createDeepSeekAdapter({
      credential: () =>
        resolveDeepSeekCredentials(env, join(dir, "missing-pi.json")),
      fetch: vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              is_available: true,
              balance_infos: [
                {
                  currency: "USD",
                  total_balance: "12.50",
                  granted_balance: "0.00",
                  topped_up_balance: "12.50",
                },
              ],
            }),
            { status: 200 },
          ),
      ) as unknown as typeof fetch,
      readCachedProvider: () => undefined,
      deleteCachedProvider: () => {},
    });

    const deepseekQuota = await deepseekAdapter.fetchQuota({
      allowKeychainPrompt: false,
      refreshCredentials: false,
    });
    expect(deepseekQuota.state.status).toBe("fresh");
    expect(deepseekQuota.attempts).toContainEqual({
      source: DEEPSEEK_JCODE_SOURCE,
      status: "success",
    });
    expect(JSON.stringify(deepseekQuota)).not.toContain(deepseekKey);

    const openrouterAdapter = createOpenRouterAdapter({
      credential: () =>
        resolveOpenRouterCredentials(env, join(dir, "missing-pi.json")),
      fetch: vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              data: {
                label: "jcode-key",
                limit: 20,
                limit_remaining: 15,
                usage: 5,
              },
            }),
            { status: 200 },
          ),
      ) as unknown as typeof fetch,
      readCachedProvider: () => undefined,
      deleteCachedProvider: () => {},
    });

    const openrouterQuota = await openrouterAdapter.fetchQuota({
      allowKeychainPrompt: false,
      refreshCredentials: false,
    });
    expect(openrouterQuota.state.status).toBe("fresh");
    expect(openrouterQuota.attempts).toContainEqual({
      source: OPENROUTER_JCODE_SOURCE,
      status: "success",
    });
    expect(JSON.stringify(openrouterQuota)).not.toContain(openrouterKey);
  });

  it("reports Jcode sources in CLI auth and quota output without leaking secrets", async () => {
    const dir = createTempDir();
    const jcodeHome = join(dir, "jcode-home");
    const xdgConfig = join(dir, "xdg-config");
    mkdirSync(jcodeHome, { recursive: true });
    mkdirSync(join(xdgConfig, "jcode"), { recursive: true });

    const agyToken = "synthetic-cli-agy-secret";
    const deepseekKey = "synthetic-cli-deepseek-secret";
    writeFileSync(
      join(jcodeHome, "antigravity_oauth.json"),
      JSON.stringify({
        access_token: agyToken,
        refresh_token: "synthetic-cli-agy-refresh",
        expires_at: Date.now() + 3_600_000,
      }),
    );
    writeFileSync(
      join(xdgConfig, "jcode", "deepseek.env"),
      `DEEPSEEK_API_KEY=${deepseekKey}\n`,
    );

    vi.stubEnv("HOME", dir);
    vi.stubEnv("USERPROFILE", dir);
    vi.stubEnv("JCODE_HOME", jcodeHome);
    vi.stubEnv("XDG_CONFIG_HOME", xdgConfig);
    vi.stubEnv("DEEPSEEK_API_KEY", "");
    vi.stubEnv("PI_CODING_AGENT_DIR", join(dir, "no-pi"));

    const authJson = await authCommand(
      ["--provider", "agy,deepseek", "--json"],
      { binPath: "quota-axi" },
    );
    const authReport = JSON.parse(authJson) as AuthResponse;
    expect(authJson).not.toContain(agyToken);
    expect(authJson).not.toContain("synthetic-cli-agy-refresh");
    expect(authJson).not.toContain(deepseekKey);
    expect(
      authReport.auth
        .find((p) => p.provider === "agy")
        ?.sources.find((s) => s.source === JCODE_ANTIGRAVITY_SOURCE)?.status,
    ).toBe("available");
    expect(
      authReport.auth
        .find((p) => p.provider === "deepseek")
        ?.sources.find((s) => s.source === DEEPSEEK_JCODE_SOURCE)?.status,
    ).toBe("available");

    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              is_available: true,
              balance_infos: [
                {
                  currency: "USD",
                  total_balance: "9.00",
                  granted_balance: "0.00",
                  topped_up_balance: "9.00",
                },
              ],
            }),
            { status: 200 },
          ),
      ),
    );
    const quotaJson = await quotaCommand(
      ["--provider", "deepseek", "--no-credential-refresh", "--full", "--json"],
      { binPath: "quota-axi" },
    );
    const quotaReport = JSON.parse(quotaJson) as QuotaAxiResponse;
    expect(quotaReport.providers[0]?.state.status).toBe("fresh");
    expect(quotaReport.providers[0]?.attempts).toContainEqual({
      source: DEEPSEEK_JCODE_SOURCE,
      status: "success",
    });
    expect(quotaJson).not.toContain(deepseekKey);
  });
});
