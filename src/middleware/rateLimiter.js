/**
 * In-memory sliding-window rate limiter.
 * For multi-instance horizontal scaling, swap this store with Redis INCR/EXPIRE.
 */
export class RateLimiter {
  constructor() {
    this.buckets = new Map();
  }

  /**
   * Checks and records a hit for the given key.
   * Returns { allowed, remaining, retryAfterSeconds }.
   */
  consume(key, maxRequests, windowSeconds) {
    const nowMs = Date.now();
    const windowStart = nowMs - windowSeconds * 1000;

    let timestamps = this.buckets.get(key);
    if (!timestamps) {
      timestamps = [];
      this.buckets.set(key, timestamps);
    }

    // Prune timestamps outside the rolling window
    while (timestamps.length > 0 && timestamps[0] <= windowStart) {
      timestamps.shift();
    }

    if (timestamps.length >= maxRequests) {
      const oldestMs = timestamps[0];
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((oldestMs + windowSeconds * 1000 - nowMs) / 1000)
      );
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds,
      };
    }

    timestamps.push(nowMs);
    return {
      allowed: true,
      remaining: Math.max(0, maxRequests - timestamps.length),
      retryAfterSeconds: 0,
    };
  }

  reset() {
    this.buckets.clear();
  }
}
