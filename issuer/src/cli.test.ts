import { describe, expect, test } from "bun:test";
import { parseInviteCreateArgs } from "./cli.ts";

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
