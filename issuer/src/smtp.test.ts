import { afterEach, describe, expect, test } from "bun:test";

import { ConfigError } from "./errors.ts";
import {
  buildSmtpTransportOptions,
  getSmtpFrom,
  parseSmtpPort,
  validateSmtpStartup,
} from "./smtp.ts";

const savedFrom = process.env.SMTP_FROM;

afterEach(() => {
  if (savedFrom === undefined) delete process.env.SMTP_FROM;
  else process.env.SMTP_FROM = savedFrom;
});

describe("SMTP env edge cases", () => {
  test("parseSmtpPort treats unset, empty, and whitespace-only as 587", () => {
    expect(parseSmtpPort(undefined)).toBe(587);
    expect(parseSmtpPort("")).toBe(587);
    expect(parseSmtpPort("   ")).toBe(587);
    expect(parseSmtpPort(" 465 ")).toBe(465);
  });

  test("parseSmtpPort rejects invalid or out-of-range ports", () => {
    for (const bad of ["0", "-1", "70000", "abc", "587.5"]) {
      expect(() => parseSmtpPort(bad)).toThrow(ConfigError);
    }
  });

  test("getSmtpFrom requires a non-empty address", () => {
    delete process.env.SMTP_FROM;
    expect(() => getSmtpFrom()).toThrow(ConfigError);

    process.env.SMTP_FROM = "";
    expect(() => getSmtpFrom()).toThrow(ConfigError);

    process.env.SMTP_FROM = "   ";
    expect(() => getSmtpFrom()).toThrow(ConfigError);

    process.env.SMTP_FROM = "  auth@example.com  ";
    expect(getSmtpFrom()).toBe("auth@example.com");
  });

  test("buildSmtpTransportOptions sets requireTLS on STARTTLS ports unless SMTP_TLS_INSECURE=true", () => {
    const base = {
      SMTP_HOST: "smtp.example.com",
      SMTP_USER: "user",
      SMTP_PASS: "pass",
    };

    const startTls = buildSmtpTransportOptions({ ...base, SMTP_PORT: "587" });
    expect(startTls.secure).toBe(false);
    expect(startTls.requireTLS).toBe(true);
    expect(startTls.tls.rejectUnauthorized).toBe(true);

    const insecure = buildSmtpTransportOptions({
      ...base,
      SMTP_PORT: "587",
      SMTP_TLS_INSECURE: "true",
    });
    expect(insecure.secure).toBe(false);
    expect(insecure.requireTLS).toBe(false);
    expect(insecure.tls.rejectUnauthorized).toBe(false);

    const implicitTls = buildSmtpTransportOptions({ ...base, SMTP_PORT: "465" });
    expect(implicitTls.secure).toBe(true);
    expect("requireTLS" in implicitTls).toBe(false);
  });

  test("validateSmtpStartup requires SMTP_FROM along with host/user/pass unless devMode or disableSignup", () => {
    const partial = {
      SMTP_HOST: "smtp.example.com",
      SMTP_USER: "user",
      SMTP_PASS: "pass",
    };
    expect(() => validateSmtpStartup(false, false, partial)).toThrow(ConfigError);
    expect(() =>
      validateSmtpStartup(false, false, { ...partial, SMTP_FROM: "auth@example.com" }),
    ).not.toThrow();
    expect(() => validateSmtpStartup(true, false, partial)).not.toThrow();
    expect(() => validateSmtpStartup(false, true, partial)).not.toThrow();
  });
});
