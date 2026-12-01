import { describe, expect, test } from "bun:test";
import { parseInviteCreateArgs, resolvePasswordInput } from "./cli.ts";

describe("parseInviteCreateArgs", () => {
  test("parses valid --email and --ttl flags", () => {
    expect(parseInviteCreateArgs([])).toEqual({ email: undefined, ttl: undefined });
    expect(parseInviteCreateArgs(["--email", "user@example.com"])).toEqual({
      email: "user@example.com",
      ttl: undefined,
    });
    expect(parseInviteCreateArgs(["--ttl", "24h", "--email", "user@example.com"])).toEqual({
      email: "user@example.com",
      ttl: "24h",
    });
  });

  test("rejects unknown flags, positional args, and missing values", () => {
    expect(() => parseInviteCreateArgs(["--unknown"])).toThrow("Unknown flag");
    expect(() => parseInviteCreateArgs(["user@example.com"])).toThrow("Unknown flag");
    expect(() => parseInviteCreateArgs(["--email"])).toThrow("Missing value for --email");
    expect(() => parseInviteCreateArgs(["--ttl"])).toThrow("Missing value for --ttl");
    expect(() => parseInviteCreateArgs(["--email", "--ttl", "7d"])).toThrow(
      "Missing value for --email",
    );
  });
});

describe("resolvePasswordInput", () => {
  test("prefers CLI arg, then non-empty USER_PASSWORD, and treats empty USER_PASSWORD as unset", async () => {
    let stdinCalls = 0;
    const readStdin = async () => {
      stdinCalls += 1;
      return "from-stdin-password";
    };

    expect(await resolvePasswordInput("arg-pass", "env-pass", readStdin)).toBe("arg-pass");
    expect(await resolvePasswordInput(undefined, "env-pass", readStdin)).toBe("env-pass");
    expect(stdinCalls).toBe(0);

    expect(await resolvePasswordInput(undefined, "", readStdin)).toBe("from-stdin-password");
    expect(await resolvePasswordInput(undefined, undefined, readStdin)).toBe("from-stdin-password");
    expect(stdinCalls).toBe(2);
  });
});
