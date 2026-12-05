import { describe, expect, it } from "vitest";
import {
  fingerprintIdempotencyKey,
  InvalidIdempotencyKeyError,
} from "./idempotency.js";

describe("idempotency key helpers", () => {
  it("accepts minimum and maximum lengths and returns only a fingerprint", () => {
    const minimumKey = "A".repeat(22);
    const maximumKey = "Z".repeat(128);
    expect(fingerprintIdempotencyKey(minimumKey)).toMatch(/^v1:[a-f0-9]{64}$/);
    expect(fingerprintIdempotencyKey(maximumKey)).toMatch(/^v1:[a-f0-9]{64}$/);
    expect(fingerprintIdempotencyKey(minimumKey)).not.toContain(minimumKey);
  });

  it("rejects invalid lengths, unsupported characters, repeated and non-string values", () => {
    for (const invalid of [
      undefined,
      "",
      "short",
      ` ${"A".repeat(22)} `,
      "A".repeat(21),
      "A".repeat(129),
      `${"A".repeat(21)}\n`,
      `${"A".repeat(22)}\r\n`,
      `${"A".repeat(22)},`,
      `${"A".repeat(22)},${"B".repeat(22)}`,
      ["A".repeat(22)],
      null,
      42,
      `A${"A".repeat(20)}.`,
    ]) {
      expect(() => fingerprintIdempotencyKey(invalid)).toThrow(
        InvalidIdempotencyKeyError,
      );
    }
  });

  it("fingerprints keys identically only for identical case-sensitive keys", () => {
    const key = "AbCdEfGhIjKlMnOpQr012_-";
    const fingerprint = fingerprintIdempotencyKey(key);
    expect(fingerprintIdempotencyKey(key)).toBe(fingerprint);
    expect(fingerprintIdempotencyKey(key.toLowerCase())).not.toBe(fingerprint);
    expect(fingerprintIdempotencyKey("A".repeat(22))).not.toBe(fingerprint);
  });

  it("does not expose raw keys in fingerprint results or error messages", () => {
    const rawKey = "secretClientKey-value_0123456789";
    expect(fingerprintIdempotencyKey(rawKey)).not.toContain(rawKey);
    expect(() => fingerprintIdempotencyKey(rawKey + ".")).toThrow(
      InvalidIdempotencyKeyError,
    );
    try {
      fingerprintIdempotencyKey(rawKey + ".");
    } catch (error) {
      expect(String(error)).not.toContain(rawKey);
    }
  });
});
