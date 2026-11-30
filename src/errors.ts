import type { FetchStatus, GatewayErrorCode, PolicyDecision } from "./types.js";

/** Base class for every error the gateway reports. `code` is what callers branch on. */
export class GatewayError extends Error {
  constructor(
    readonly code: GatewayErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = new.target.name;
  }
}

/** The configuration itself is unusable: unknown keys, bad values, patterns that do not compile. */
export class ConfigError extends GatewayError {
  constructor(
    message: string,
    options: { code?: GatewayErrorCode; cause?: unknown } = {},
  ) {
    super(options.code ?? "invalid_config", message, { cause: options.cause });
    this.name = new.target.name;
  }
}

/** A selected backend cannot run: missing key, missing index, refused engine, or a vendor setting the operator has not confirmed. */
export class BackendNotConfiguredError extends ConfigError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, { code: "backend_not_configured", cause: options?.cause });
    this.name = new.target.name;
  }
}

/** A backend answered with an error or could not be reached. Never contains credentials or the raw query. */
export class BackendError extends GatewayError {
  constructor(
    message: string,
    readonly status?: number,
    options?: ErrorOptions,
  ) {
    super("backend_error", message, options);
    this.name = new.target.name;
  }
}

export class RequestError extends GatewayError {
  constructor(message: string) {
    super("invalid_request", message);
    this.name = new.target.name;
  }
}

export class PolicyDenialError extends GatewayError {
  constructor(readonly decision: PolicyDecision) {
    super("policy_denied", `Blocked by policy: ${decision.reason}`);
    this.name = new.target.name;
  }
}

export class RedactionError extends GatewayError {
  constructor(message: string, options?: ErrorOptions) {
    super("redaction_failed", message, options);
    this.name = new.target.name;
  }
}

export class SsrfError extends GatewayError {
  constructor(
    message: string,
    readonly status?: FetchStatus,
  ) {
    super("ssrf_blocked", message);
    this.name = new.target.name;
  }
}

export class FetchError extends GatewayError {
  constructor(
    readonly status: FetchStatus,
  ) {
    super("fetch_failed", `Fetch failed (${status.status})${status.detail ? `: ${status.detail}` : ""}`);
    this.name = new.target.name;
  }
}

export class AuditError extends GatewayError {
  constructor(message: string, options?: ErrorOptions) {
    super("audit_write_failed", message, options);
    this.name = new.target.name;
  }
}

/** Anything a rule was meant to catch but did not. Reported without internal details. */
export class InternalError extends GatewayError {
  constructor(message = "unexpected internal error") {
    super("internal_error", message);
    this.name = new.target.name;
  }
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
