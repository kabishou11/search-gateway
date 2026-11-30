import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { PolicyEngine, matchesDomain } from "../src/policy/engine.js";
import { makeConfig } from "./helpers.js";

import type { PolicyDecision } from "../src/types.js";

function engine(policy: Record<string, unknown>): PolicyEngine {
  return new PolicyEngine(makeConfig({ policy }).policy);
}

function allow(subject: PolicyDecision["subject"]): PolicyDecision {
  return { decision: "allow", subject, reason: "allowed" };
}

describe("policy engine", () => {
  describe("A. policy allow", () => {
    it("permits a query that targets a domain on the allow list", () => {
      const decision = engine({ domains: { allow: ["docs.example.org"] } }).checkQuery(
        "site:docs.example.org caching guide",
      );
      assert.deepEqual(decision, allow("query"));
    });

    it("permits a query with no explicit domain target even when an allow list is set", () => {
      const decision = engine({ domains: { allow: ["docs.example.org"] } }).checkQuery(
        "caching guide for nginx index.html",
      );
      assert.deepEqual(decision, allow("query"));
    });

    it("permits any backend when no source list is configured", () => {
      const policy = engine({});
      assert.deepEqual(policy.checkBackend("local"), allow("backend"));
      assert.deepEqual(policy.checkBackend("brave"), allow("backend"));
    });

    it("permits a backend named in sources.allow", () => {
      const decision = engine({ sources: { allow: ["brave", "kagi"] } }).checkBackend("brave");
      assert.deepEqual(decision, allow("backend"));
    });

    it("permits a result URL on an allow-listed domain, including its subdomains", () => {
      const policy = engine({ domains: { allow: ["docs.example.org"] } });
      assert.deepEqual(policy.checkUrl("https://docs.example.org/guide"), allow("url"));
      assert.deepEqual(policy.checkUrl("https://api.docs.example.org/v1"), allow("url"));
    });
  });

  describe("B. policy deny", () => {
    it("denies a query that targets a denied domain and cites the rule", () => {
      const decision = engine({ domains: { deny: ["pastebin.com"] } }).checkQuery(
        "site:pastebin.com leaked credentials",
      );
      assert.deepEqual(decision, {
        decision: "deny",
        subject: "query",
        reason: "query_domain_denied",
        rule: { list: "domains.deny", index: 0, pattern: "pastebin.com" },
      });
    });

    it("denies a query that embeds a URL on a denied domain", () => {
      const decision = engine({ domains: { deny: ["corp.example"] } }).checkQuery(
        "see http://wiki.corp.example/page for the plan",
      );
      assert.equal(decision.decision, "deny");
      assert.equal(decision.reason, "query_domain_denied");
    });

    it("denies a query that names a denied host in plain text", () => {
      const decision = engine({ domains: { deny: ["corp.example"] } }).checkQuery(
        "project phoenix on sharepoint.corp.example",
      );
      assert.equal(decision.decision, "deny");
      assert.equal(decision.reason, "query_domain_denied");
    });

    it("denies a query whose email address is on a denied domain", () => {
      const decision = engine({ domains: { deny: ["corp.example"] } }).checkQuery(
        "write to bob@wiki.corp.example about the plan",
      );
      assert.equal(decision.decision, "deny");
      assert.equal(decision.reason, "query_domain_denied");
    });

    it("denies a query containing a denied term and cites the rule instead of echoing the term", () => {
      const decision = engine({ query: { denyTerms: ["project phoenix"] } }).checkQuery(
        "budget for Project Phoenix 2026",
      );
      assert.deepEqual(decision, {
        decision: "deny",
        subject: "query",
        reason: "query_term_denied",
        rule: { list: "query.deny_terms", index: 0 },
      });
    });

    it("denies a query that explicitly targets a domain outside the allow list", () => {
      const decision = engine({ domains: { allow: ["docs.example.org"] } }).checkQuery(
        "site:github.com caching",
      );
      assert.deepEqual(decision, {
        decision: "deny",
        subject: "query",
        reason: "query_domain_not_allowed",
      });
    });

    it("denies a backend listed in sources.deny", () => {
      const decision = engine({ sources: { deny: ["tavily"] } }).checkBackend("tavily");
      assert.deepEqual(decision, {
        decision: "deny",
        subject: "backend",
        reason: "backend_denied",
        rule: { list: "sources.deny", index: 0, pattern: "tavily" },
      });
    });

    it("denies a backend outside sources.allow", () => {
      const decision = engine({ sources: { allow: ["brave"] } }).checkBackend("local");
      assert.deepEqual(decision, {
        decision: "deny",
        subject: "backend",
        reason: "backend_not_allowed",
      });
    });

    it("denies a result URL on a denied domain", () => {
      const decision = engine({ domains: { deny: ["corp.example"] } }).checkUrl(
        "https://wiki.corp.example/page",
      );
      assert.deepEqual(decision, {
        decision: "deny",
        subject: "url",
        reason: "url_domain_denied",
        rule: { list: "domains.deny", index: 0, pattern: "corp.example" },
      });
    });

    it("denies a result URL outside the allow list", () => {
      const decision = engine({ domains: { allow: ["docs.example.org"] } }).checkUrl(
        "https://pastebin.com/raw/abcd",
      );
      assert.deepEqual(decision, {
        decision: "deny",
        subject: "url",
        reason: "url_domain_not_allowed",
      });
    });

    it("denies a result URL that cannot be parsed or is not http(s)", () => {
      const policy = engine({});
      for (const url of ["not a url", "ftp://docs.example.org/x", "file:///etc/passwd", ""]) {
        const decision = policy.checkUrl(url);
        assert.equal(decision.decision, "deny", url);
        assert.equal(decision.reason, "url_invalid", url);
      }
    });

    it("denies an empty or whitespace-only query", () => {
      const policy = engine({});
      for (const query of ["", "   "]) {
        const decision = policy.checkQuery(query);
        assert.equal(decision.decision, "deny");
        assert.equal(decision.reason, "query_empty");
      }
    });

    it("denies a query longer than query.max_length", () => {
      const decision = engine({ query: { maxLength: 16 } }).checkQuery("caching guide and much more");
      assert.equal(decision.decision, "deny");
      assert.equal(decision.reason, "query_too_long");
    });

    it("applies default: deny to a query with no explicit domain target", () => {
      const policy = engine({ default: "deny", domains: { allow: ["docs.example.org"] } });
      const denied = policy.checkQuery("caching guide");
      assert.equal(denied.decision, "deny");
      assert.equal(denied.reason, "default_deny");
      assert.deepEqual(policy.checkQuery("site:docs.example.org caching guide"), allow("query"));
    });

    it("does not treat an email address as a domain target", () => {
      const decision = engine({ domains: { allow: ["docs.example.org"] } }).checkQuery(
        "docs for bob@gmail.com site:docs.example.org",
      );
      assert.deepEqual(decision, allow("query"));
    });

    it("does not treat an email domain as an explicit allow-list target", () => {
      const decision = engine({ domains: { allow: ["docs.example.org"] } }).checkQuery(
        "write to bob@gmail.com about caching",
      );
      assert.deepEqual(decision, allow("query"));
    });
  });

  describe("domain matching", () => {
    it("matches the host itself and any subdomain", () => {
      assert.equal(matchesDomain("docs.example.org", "example.org"), true);
      assert.equal(matchesDomain("example.org", "example.org"), true);
      assert.equal(matchesDomain("a.b.example.org", "example.org"), true);
    });

    it("does not match a different domain that merely shares a suffix", () => {
      assert.equal(matchesDomain("notexample.org", "example.org"), false);
      assert.equal(matchesDomain("example.org.evil.com", "example.org"), false);
    });

    it("ignores case and a trailing dot", () => {
      assert.equal(matchesDomain("DOCS.Example.ORG.", "example.org"), true);
      assert.equal(matchesDomain("docs.example.org", "EXAMPLE.ORG"), true);
    });

    it("treats a leading *. as the same domain rule", () => {
      assert.equal(matchesDomain("docs.example.org", "*.example.org"), true);
      assert.equal(matchesDomain("example.org", "*.example.org"), true);
      assert.equal(matchesDomain("other.com", "*.example.org"), false);
    });
  });
});
