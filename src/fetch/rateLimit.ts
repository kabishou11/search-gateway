export interface RateLimitOptions {
  /** Minimum spacing between requests once the burst is used up. */
  intervalMs: number;
  /** Requests that may be sent back to back. */
  burst: number;
  /** Longest wait a request may tolerate; beyond that it is refused. */
  maxWaitMs: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

interface HostState {
  credits: number;
  lastAt: number;
}

export class RateLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

const defaultSleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Per-host token bucket. Each host has its own bucket, so one slow site never delays
 * another, and a site's `Crawl-delay` can widen the interval for that host alone.
 */
export class HostRateLimiter {
  private readonly hosts = new Map<string, HostState>();
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(private readonly options: RateLimitOptions) {
    if (!(options.intervalMs > 0) || !(options.burst >= 1) || !(options.maxWaitMs >= 0)) {
      throw new RangeError("rate limit needs intervalMs > 0, burst >= 1 and maxWaitMs >= 0");
    }
    this.now = options.now ?? (() => Date.now());
    this.sleep = options.sleep ?? defaultSleep;
  }

  /**
   * Resolves once the caller may send, after sleeping if needed, and returns the wait
   * in milliseconds. Rejects with `RateLimitError` when the wait would exceed
   * `maxWaitMs`, so a request is delayed or refused but never dropped silently.
   */
  async acquire(host: string, options: { minIntervalMs?: number } = {}): Promise<number> {
    const baseInterval = this.options.intervalMs;
    const interval = Math.max(baseInterval, Math.floor(options.minIntervalMs ?? 0));
    // Under a wider interval (a crawl-delay) the burst does not apply: one request per period.
    const burst = interval > baseInterval ? 1 : this.options.burst;

    const at = this.now();
    const state = this.hosts.get(host) ?? { credits: burst, lastAt: at };
    const credits = Math.min(burst, state.credits + (at - state.lastAt) / interval);

    let wait = 0;
    if (credits < 1) {
      wait = Math.ceil((1 - credits) * interval);
      if (wait > this.options.maxWaitMs) {
        throw new RateLimitError(`rate limit for ${host}: would need to wait ${wait} ms, above the ${this.options.maxWaitMs} ms allowed`);
      }
      await this.sleep(wait);
    }

    this.hosts.set(host, {
      credits: Math.min(burst, credits + wait / interval) - 1,
      lastAt: at + wait,
    });
    return wait;
  }
}
