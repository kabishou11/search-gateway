import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ConfigError } from "../src/errors.js";
import { Redactor, type RedactionPattern } from "../src/redaction/redactor.js";

const CUSTOM: RedactionPattern[] = [{ label: "TICKET", pattern: "\\b[A-Z]{2,6}-\\d{2,6}\\b" }];

function redact(text: string, patterns: RedactionPattern[] = CUSTOM): ReturnType<Redactor["redact"]> {
  return new Redactor(patterns).redact(text);
}

describe("redactor", () => {
  describe("personal data", () => {
    it("replaces email addresses", () => {
      const result = redact("write to jane.doe+news@example.co.uk today");
      assert.equal(result.text, "write to [EMAIL] today");
      assert.deepEqual(result.counts, { email: 1 });
      assert.equal(result.redacted, true);
    });

    it("replaces international phone numbers", () => {
      assert.equal(redact("call +1 (555) 123-4567 now").text, "call [PHONE] now");
      assert.equal(redact("call +44 20 7946 0958 now").text, "call [PHONE] now");
    });

    it("replaces national-id shaped numbers", () => {
      const result = redact("ssn 123-45-6789 on file");
      assert.equal(result.text, "ssn [NATIONAL_ID] on file");
      assert.deepEqual(result.counts, { national_id: 1 });
    });

    it("replaces valid payment card numbers and leaves other digit groups alone", () => {
      assert.equal(redact("card 4111 1111 1111 1111 expired").text, "card [PAYMENT_CARD] expired");
      assert.equal(redact("order 4111 1111 1111 1112 failed").text, "order 4111 1111 1111 1112 failed");
    });
  });

  describe("secrets", () => {
    const secrets = [
      "sk-proj-abcdefghijklmnopqrstuvwx",
      "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
      "xoxb-123456789012-abcdefghij",
      "AKIAIOSFODNN7EXAMPLE",
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmnhl9Cs_H5meI",
      "X7kP2mQ9vL4nR8sT3wY6zA1bC5d",
      "a3f1c9d2e5b7a9c1d3e5f7a9b1c3d5e7",
    ];

    for (const secret of secrets) {
      it(`replaces a bare token: ${secret.slice(0, 8)}…`, () => {
        const result = redact(`token ${secret} end`);
        assert.equal(result.text, "token [SECRET] end");
        assert.deepEqual(result.counts, { secret: 1 });
      });
    }

    it("replaces the value of a credential assignment", () => {
      assert.equal(redact("api_key=Abc123xyz456 please").text, "[SECRET] please");
      assert.equal(redact("password: correct-horse-battery").text, "[SECRET]");
      assert.equal(redact('setting auth_token="abcdef123456" fails').text, "setting [SECRET] fails");
    });

    it("replaces bearer credentials", () => {
      assert.equal(redact("Authorization: Bearer abcdef1234567890abcdef").text, "Authorization: [SECRET]");
    });

    it("leaves ordinary colon-separated text alone", () => {
      assert.equal(redact("keyboard: cleaning tips").text, "keyboard: cleaning tips");
    });

    it("redacts an email before its local part can be mistaken for anything else", () => {
      assert.equal(redact("sk-abcdefghijklmnop@example.com").text, "[EMAIL]");
    });
  });

  describe("internal identifiers", () => {
    it("applies operator-supplied patterns with their own label", () => {
      const result = redact("PROJ-1234 is blocked PROJ-1234");
      assert.equal(result.text, "[TICKET] is blocked [TICKET]");
      assert.deepEqual(result.counts, { internal_id: 2 });
      assert.equal(result.total, 2);
    });

    it("honors pattern flags", () => {
      const result = redact("see acme-12 and ACME-13", [{ label: "ID", pattern: "acme-\\d+", flags: "i" }]);
      assert.equal(result.text, "see [ID] and [ID]");
    });

    it("replaces private network addresses", () => {
      const result = redact("hosts 10.1.2.3 192.168.1.10 172.20.0.5 and 8.8.8.8");
      assert.equal(result.text, "hosts [INTERNAL_IP] [INTERNAL_IP] [INTERNAL_IP] and 8.8.8.8");
      assert.deepEqual(result.counts, { internal_ip: 3 });
    });
  });

  describe("minimization", () => {
    it("collapses whitespace and trims the query", () => {
      assert.equal(redact("  caching   guide\tfor\nnginx  ").text, "caching guide for nginx");
    });

    it("is idempotent: placeholders survive a second pass", () => {
      const once = redact(`mail alice@example.com about PROJ-12 using sk-abcdefghijklmnopqrstuvwx`);
      const twice = redact(once.text);
      assert.equal(twice.text, once.text);
      assert.deepEqual(twice.counts, {});
    });

    it("reports how many characters of searchable text remain", () => {
      assert.equal(redact("alice.wu@corp.example.com").searchableChars, 0);
      assert.equal(redact("nginx alice.wu@corp.example.com").searchableChars, 5);
    });
  });

  describe("ordinary text is left alone by the built-in rules", () => {
    const untouched = [
      "how to configure nginx reverse proxy in production",
      "SHA-256 checksum verification",
      "ISO-9001 quality manual",
      "release v2.0.1 changelog",
      "release-2.0.1-candidate-build-20261130 artifacts",
      "Node.js v22 LTS support schedule",
      "meeting at 2026-11-30 03:54:26",
      "error code 401 unauthorized",
      "error codes 401 403 429 explained",
      "C++ and C# build flags",
    ];

    for (const text of untouched) {
      it(`leaves "${text}" unchanged`, () => {
        const result = redact(text, []);
        assert.equal(result.text, text);
        assert.equal(result.redacted, false);
        assert.deepEqual(result.counts, {});
        assert.equal(result.total, 0);
      });
    }
  });

  it("redacts consistently when many calls run at the same time", async () => {
    const redactor = new Redactor([]);
    const secret = "sk-live-9f3bQ7xLm2Rt8Vz4Hd6Yc1Nb0Ga5Es3Pr7Uw";
    const results = await Promise.all(
      Array.from({ length: 40 }, () => Promise.resolve(redactor.redact(`reach me at alice.wu@corp.example.com with ${secret}`))),
    );
    for (const result of results) {
      assert.equal(result.text, "reach me at [EMAIL] with [SECRET]");
      assert.equal(result.redacted, true);
    }
  });

  describe("fail closed on bad configuration", () => {
    it("rejects a pattern that does not compile", () => {
      assert.throws(() => new Redactor([{ label: "X", pattern: "(" }]), ConfigError);
    });

    it("rejects an empty label or pattern", () => {
      assert.throws(() => new Redactor([{ label: "", pattern: "a+" }]), ConfigError);
      assert.throws(() => new Redactor([{ label: "X", pattern: "" }]), ConfigError);
    });

    it("rejects flags that would make a pattern match position only", () => {
      assert.throws(() => new Redactor([{ label: "X", pattern: "a+", flags: "y" }]), ConfigError);
    });
  });
});
