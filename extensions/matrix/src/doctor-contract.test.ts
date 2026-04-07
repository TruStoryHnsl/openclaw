import { describe, expect, it } from "vitest";
import { legacyConfigRules } from "./doctor-contract.js";

function findRuleByMessage(fragment: string) {
  return legacyConfigRules.find((rule) => rule.message.includes(fragment));
}

describe("matrix doctor legacyConfigRules — cleartext password warnings", () => {
  // Fix (e): openclaw 2026.4.5 persists channels.matrix[.accounts.<id>].password
  // as a cleartext literal in openclaw.json and re-uses it as an eternal re-login
  // fallback. The upstream fix (b) scrubs the password after a successful exchange;
  // the doctor rules below surface the same condition to users whose auth flow
  // never completed — e.g. when an onboarding placeholder was left behind.
  //
  // SecretRefs are NOT flagged because they represent an explicit env-var /
  // external-provider workflow that the user asked for.

  describe("channel-level channels.matrix.password", () => {
    const rule = findRuleByMessage("channels.matrix.password is a persistent cleartext credential");

    it("is registered", () => {
      expect(rule).toBeDefined();
      expect(rule?.path).toEqual(["channels", "matrix"]);
    });

    it("flags a literal cleartext password", () => {
      expect(rule?.match({ password: "hunter2" })).toBe(true);
    });

    it("flags a literal cleartext password set by onboarding placeholder", () => {
      expect(rule?.match({ password: "1234" })).toBe(true);
    });

    it("ignores empty strings", () => {
      expect(rule?.match({ password: "" })).toBe(false);
      expect(rule?.match({ password: "   " })).toBe(false);
    });

    it("ignores missing password entirely", () => {
      expect(rule?.match({ homeserver: "https://example.org" })).toBe(false);
      expect(rule?.match({})).toBe(false);
    });

    it("ignores SecretRef-shaped values", () => {
      // SecretRefs live as objects, not bare strings. The rule only matches
      // cleartext — refs are an explicit auth contract and should be preserved.
      expect(rule?.match({ password: { type: "env", name: "MATRIX_PASSWORD" } })).toBe(false);
    });

    it("ignores non-record values defensively", () => {
      expect(rule?.match(null)).toBe(false);
      expect(rule?.match(undefined)).toBe(false);
      expect(rule?.match("not-a-record")).toBe(false);
    });
  });

  describe("per-account channels.matrix.accounts.<id>.password", () => {
    const rule = findRuleByMessage(
      "channels.matrix.accounts.<id>.password is a persistent cleartext credential",
    );

    it("is registered", () => {
      expect(rule).toBeDefined();
      expect(rule?.path).toEqual(["channels", "matrix", "accounts"]);
    });

    it("flags any one account with a cleartext password", () => {
      expect(
        rule?.match({
          sable: { userId: "@sable:example.org", accessToken: "syt_ok" },
          ledger: { userId: "@ledger:example.org", password: "1234" },
          north: { userId: "@north:example.org" },
        }),
      ).toBe(true);
    });

    it("does not flag when every account has only an access token", () => {
      expect(
        rule?.match({
          sable: { userId: "@sable:example.org", accessToken: "syt_ok" },
          ledger: { userId: "@ledger:example.org", accessToken: "syt_also_ok" },
        }),
      ).toBe(false);
    });

    it("does not flag when password is a SecretRef", () => {
      expect(
        rule?.match({
          advisor: {
            userId: "@advisor:example.org",
            password: { type: "env", name: "MATRIX_ADVISOR_PASSWORD" },
          },
        }),
      ).toBe(false);
    });

    it("does not flag empty-string password", () => {
      expect(
        rule?.match({
          recon: { userId: "@recon:example.org", password: "" },
        }),
      ).toBe(false);
    });

    it("handles empty accounts map", () => {
      expect(rule?.match({})).toBe(false);
    });

    it("ignores non-record account entries defensively", () => {
      expect(
        rule?.match({
          broken: "not-an-object",
          ok: { userId: "@ok:example.org", accessToken: "syt_ok" },
        }),
      ).toBe(false);
    });
  });
});
