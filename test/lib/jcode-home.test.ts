import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  parseJcodeEnvSecret,
  parseJcodeOAuthRecord,
  parseJcodeOpenAiUsage,
  parseTimestampMs,
  readJcodeAntigravityOAuth,
  readJcodeEnvFileSecret,
  readJcodeEnvFileSecretSync,
  readJcodeGeminiOAuth,
  readJcodeOpenAiUsage,
  resolveJcodeAntigravityOAuthFilePath,
  resolveJcodeAuthFilePath,
  resolveJcodeConfigDirectory,
  resolveJcodeEnvFilePath,
  resolveJcodeGeminiOAuthFilePath,
  resolveJcodeHome,
  resolveJcodeOpenAiAuthFilePath,
  resolveJcodeOpenAiUsageFilePath,
} from "../../src/lib/jcode-home.js";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "quota-axi-jcode-home-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("resolveJcodeHome and path helpers", () => {
  it("defaults to ~/.jcode when JCODE_HOME is unset or blank", () => {
    expect(resolveJcodeHome({}, () => "/home/alice", "linux")).toBe(
      join("/home/alice", ".jcode"),
    );
    expect(
      resolveJcodeHome({ JCODE_HOME: "   " }, () => "/home/alice", "linux"),
    ).toBe(join("/home/alice", ".jcode"));
  });

  it("uses JCODE_HOME and expands leading tilde across POSIX and Windows", () => {
    expect(
      resolveJcodeHome(
        { JCODE_HOME: "/custom/jcode" },
        () => "/home/alice",
        "linux",
      ),
    ).toBe("/custom/jcode");
    expect(
      resolveJcodeHome(
        { JCODE_HOME: "~/alt-jcode", HOME: "/home/bob" },
        () => "/ignored",
        "linux",
      ),
    ).toBe(join("/home/bob", "alt-jcode"));
    expect(
      resolveJcodeHome(
        { JCODE_HOME: "~", HOME: "/home/bob" },
        () => "/ignored",
        "darwin",
      ),
    ).toBe("/home/bob");
    expect(
      resolveJcodeHome(
        { JCODE_HOME: "~\\jcode-data", USERPROFILE: "C:\\Users\\bob" },
        () => "C:\\Users\\fallback",
        "win32",
      ),
    ).toBe(join("C:\\Users\\bob", "jcode-data"));
  });

  it("resolves Jcode config directory using XDG_CONFIG_HOME, APPDATA, or ~/.config/jcode", () => {
    expect(
      resolveJcodeConfigDirectory(
        { HOME: "/home/alice" },
        () => "/fallback",
        "linux",
      ),
    ).toBe(join("/home/alice", ".config", "jcode"));
    expect(
      resolveJcodeConfigDirectory(
        { XDG_CONFIG_HOME: "~/xdg-cfg", HOME: "/home/alice" },
        () => "/fallback",
        "linux",
      ),
    ).toBe(join("/home/alice", "xdg-cfg", "jcode"));
    expect(
      resolveJcodeConfigDirectory(
        { APPDATA: "C:\\Users\\alice\\AppData\\Roaming" },
        () => "C:\\Users\\alice",
        "win32",
      ),
    ).toBe(join("C:\\Users\\alice\\AppData\\Roaming", "jcode"));
  });

  it("resolves Jcode data and env file paths cleanly", () => {
    const env = {
      JCODE_HOME: "/var/jcode",
      XDG_CONFIG_HOME: "/var/config",
    };
    expect(resolveJcodeAntigravityOAuthFilePath(env, () => "/h", "linux")).toBe(
      join("/var/jcode", "antigravity_oauth.json"),
    );
    expect(resolveJcodeGeminiOAuthFilePath(env, () => "/h", "linux")).toBe(
      join("/var/jcode", "gemini_oauth.json"),
    );
    expect(resolveJcodeAuthFilePath(env, () => "/h", "linux")).toBe(
      join("/var/jcode", "auth.json"),
    );
    expect(resolveJcodeOpenAiAuthFilePath(env, () => "/h", "linux")).toBe(
      join("/var/jcode", "openai-auth.json"),
    );
    expect(resolveJcodeOpenAiUsageFilePath(env, () => "/h", "linux")).toBe(
      join("/var/jcode", "openai_oauth_usage.json"),
    );
    expect(
      resolveJcodeEnvFilePath("deepseek.env", env, () => "/h", "linux"),
    ).toBe(join("/var/config", "jcode", "deepseek.env"));
  });
});

describe("parseTimestampMs and OAuth file parsing", () => {
  it("parses millisecond epochs, second epochs, numeric strings, and ISO timestamps", () => {
    expect(parseTimestampMs(1_800_000_000_000)).toBe(1_800_000_000_000);
    expect(parseTimestampMs(1_800_000_000)).toBe(1_800_000_000_000);
    expect(parseTimestampMs("1800000000")).toBe(1_800_000_000_000);
    expect(parseTimestampMs("2030-01-01T00:00:00.000Z")).toBe(
      Date.parse("2030-01-01T00:00:00.000Z"),
    );
    expect(parseTimestampMs(0)).toBeUndefined();
    expect(parseTimestampMs(-100)).toBeUndefined();
    expect(parseTimestampMs("not-a-timestamp")).toBeUndefined();
  });

  it("parses valid OAuth records and never retains refresh_token values", () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const futureSeconds = Math.floor(
      Date.parse("2026-06-01T02:00:00.000Z") / 1000,
    );
    const available = parseJcodeOAuthRecord(
      {
        access_token: "synthetic-access-token",
        refresh_token: "synthetic-refresh-secret-must-not-leak",
        expires_at: futureSeconds,
        email: "user@example.com",
        project_id: "proj-123",
      },
      "/jcode/antigravity_oauth.json",
      now,
    );
    expect(available).toEqual({
      status: "available",
      path: "/jcode/antigravity_oauth.json",
      credentials: {
        accessToken: "synthetic-access-token",
        expiresAtMs: futureSeconds * 1000,
        email: "user@example.com",
        projectId: "proj-123",
      },
    });
    expect(JSON.stringify(available)).not.toContain(
      "synthetic-refresh-secret-must-not-leak",
    );
  });

  it("classifies expired OAuth records with refresh_token presence only", () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const pastMs = Date.parse("2026-05-31T23:00:00.000Z");
    const refreshable = parseJcodeOAuthRecord(
      {
        access: "synthetic-expired-access",
        refresh: "synthetic-refresh-value",
        expires: pastMs,
      },
      "/jcode/gemini_oauth.json",
      now,
    );
    expect(refreshable).toEqual({
      status: "expired",
      refreshable: true,
      path: "/jcode/gemini_oauth.json",
      credentials: {
        accessToken: "synthetic-expired-access",
        expiresAtMs: pastMs,
      },
    });
    expect(JSON.stringify(refreshable)).not.toContain(
      "synthetic-refresh-value",
    );

    const nonRefreshable = parseJcodeOAuthRecord(
      {
        access_token: "synthetic-expired-access",
        expires_at: pastMs,
      },
      "/jcode/gemini_oauth.json",
      now,
    );
    expect(nonRefreshable).toMatchObject({
      status: "expired",
      refreshable: false,
    });
  });

  it("rejects malformed, template, command, and bad-expiry OAuth records", () => {
    expect(parseJcodeOAuthRecord(null, "/p")).toEqual({
      status: "invalid",
      path: "/p",
    });
    expect(
      parseJcodeOAuthRecord({ access_token: "$JCODE_TOKEN" }, "/p"),
    ).toEqual({ status: "invalid", path: "/p" });
    expect(
      parseJcodeOAuthRecord({ access_token: "!cat /etc/passwd" }, "/p"),
    ).toEqual({ status: "invalid", path: "/p" });
    expect(
      parseJcodeOAuthRecord(
        { access_token: "valid-token", expires_at: "not-a-date" },
        "/p",
      ),
    ).toEqual({ status: "invalid", path: "/p" });
  });

  it("reads Antigravity and Gemini OAuth files from JCODE_HOME and handles missing/error/oversized", async () => {
    const dir = createTempDir();
    const now = Date.parse("2026-06-01T00:00:00.000Z");

    const missing = await readJcodeAntigravityOAuth({
      environment: { JCODE_HOME: dir },
      now: () => now,
    });
    expect(missing).toEqual({
      status: "missing",
      path: join(dir, "antigravity_oauth.json"),
    });

    writeFileSync(
      join(dir, "gemini_oauth.json"),
      JSON.stringify({
        access_token: "synthetic-gemini-token",
        expires_at: now + 60_000,
        email: "dev@example.com",
      }),
    );
    const gemini = await readJcodeGeminiOAuth({
      environment: { JCODE_HOME: dir },
      now: () => now,
    });
    expect(gemini).toEqual({
      status: "available",
      path: join(dir, "gemini_oauth.json"),
      credentials: {
        accessToken: "synthetic-gemini-token",
        expiresAtMs: now + 60_000,
        email: "dev@example.com",
      },
    });

    const unreadable = await readJcodeAntigravityOAuth({
      environment: { JCODE_HOME: dir },
      readFile: async () => {
        throw Object.assign(new Error("permission denied"), {
          code: "EACCES",
        });
      },
    });
    expect(unreadable.status).toBe("error");

    const oversized = await readJcodeAntigravityOAuth({
      environment: { JCODE_HOME: dir },
      readFile: async () => Buffer.alloc(65 * 1024, 0x20),
    });
    expect(oversized.status).toBe("invalid");
  });
});

describe("OpenAI OAuth usage ledger parsing", () => {
  it("parses valid openai_oauth_usage.json files", async () => {
    const dir = createTempDir();
    writeFileSync(
      join(dir, "openai_oauth_usage.json"),
      JSON.stringify({
        accounts: {
          default: {
            first_recorded: 1764000000,
            lifetime: {
              requests: 12,
              input: 1000,
              output: 500,
              cached: 200,
              known_usd: 0.42,
              unpriced_requests: 0,
              incomplete_requests: 1,
            },
            days: {
              "2026-11-25": {
                requests: 5,
                input: 400,
                output: 200,
                cached: 100,
                known_usd: 0.15,
                unpriced_requests: 0,
                incomplete_requests: 0,
              },
            },
          },
        },
      }),
    );

    const parsed = await readJcodeOpenAiUsage({
      environment: { JCODE_HOME: dir },
    });
    expect(parsed).toEqual({
      status: "available",
      path: join(dir, "openai_oauth_usage.json"),
      accounts: {
        default: {
          label: "default",
          firstRecorded: 1764000000,
          lifetime: {
            requests: 12,
            input: 1000,
            output: 500,
            cached: 200,
            knownUsd: 0.42,
            unpricedRequests: 0,
            incompleteRequests: 1,
          },
          days: {
            "2026-11-25": {
              requests: 5,
              input: 400,
              output: 200,
              cached: 100,
              knownUsd: 0.15,
              unpricedRequests: 0,
              incompleteRequests: 0,
            },
          },
        },
      },
    });
  });

  it("rejects malformed or negative usage counters", () => {
    expect(parseJcodeOpenAiUsage({}, "/u.json")).toEqual({
      status: "invalid",
      path: "/u.json",
    });
    expect(
      parseJcodeOpenAiUsage(
        {
          accounts: {
            default: {
              lifetime: {
                requests: -1,
                input: 0,
                output: 0,
                cached: 0,
                known_usd: 0,
                unpriced_requests: 0,
                incomplete_requests: 0,
              },
            },
          },
        },
        "/u.json",
      ),
    ).toEqual({ status: "invalid", path: "/u.json" });
  });
});

describe("Jcode .env secret parsing", () => {
  it("parses plain, export-prefixed, and quoted env assignments while ignoring comments", () => {
    const contents = [
      "# comment line",
      "",
      'export DEEPSEEK_API_KEY="sk-deepseek-synthetic-123"',
    ].join("\n");
    expect(
      parseJcodeEnvSecret(contents, ["DEEPSEEK_API_KEY"], "/cfg/deepseek.env"),
    ).toEqual({
      status: "available",
      key: "sk-deepseek-synthetic-123",
      path: "/cfg/deepseek.env",
    });

    expect(
      parseJcodeEnvSecret(
        "OPENROUTER_API_KEY='sk-or-synthetic-456'\n",
        ["OPENROUTER_API_KEY"],
        "/cfg/openrouter.env",
      ),
    ).toEqual({
      status: "available",
      key: "sk-or-synthetic-456",
      path: "/cfg/openrouter.env",
    });
  });

  it("rejects template/command references and handles missing/oversized files", async () => {
    expect(
      parseJcodeEnvSecret(
        "DEEPSEEK_API_KEY=${DEEPSEEK_API_KEY}",
        ["DEEPSEEK_API_KEY"],
        "/cfg/deepseek.env",
      ),
    ).toEqual({ status: "invalid", path: "/cfg/deepseek.env" });
    expect(
      parseJcodeEnvSecret(
        "DEEPSEEK_API_KEY=!op read secret",
        ["DEEPSEEK_API_KEY"],
        "/cfg/deepseek.env",
      ),
    ).toEqual({ status: "invalid", path: "/cfg/deepseek.env" });

    const dir = createTempDir();
    const envPath = join(dir, "openrouter.env");
    expect(readJcodeEnvFileSecretSync(envPath, ["OPENROUTER_API_KEY"])).toEqual(
      {
        status: "missing",
        path: envPath,
      },
    );

    writeFileSync(envPath, "OPENROUTER_API_KEY=sk-or-sync-test\n");
    expect(readJcodeEnvFileSecretSync(envPath, ["OPENROUTER_API_KEY"])).toEqual(
      {
        status: "available",
        key: "sk-or-sync-test",
        path: envPath,
      },
    );
    expect(
      await readJcodeEnvFileSecret(envPath, ["OPENROUTER_API_KEY"]),
    ).toEqual({
      status: "available",
      key: "sk-or-sync-test",
      path: envPath,
    });

    const oversized = await readJcodeEnvFileSecret(
      envPath,
      ["OPENROUTER_API_KEY"],
      async () => Buffer.alloc(65 * 1024, 0x41),
    );
    expect(oversized).toEqual({ status: "invalid", path: envPath });
  });
});
