import { createHash } from "node:crypto";

export const IDEMPOTENCY_KEY_FINGERPRINT_DOMAIN =
  "agenttrust/idempotency-key-fingerprint/v1";
export const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9_-]{22,128}$/;

export class InvalidIdempotencyKeyError extends Error {
  constructor() {
    super("Invalid idempotency key.");
    this.name = "InvalidIdempotencyKeyError";
  }
}

export function fingerprintIdempotencyKey(rawHeaderValue: unknown): string {
  if (
    typeof rawHeaderValue !== "string" ||
    !IDEMPOTENCY_KEY_PATTERN.test(rawHeaderValue)
  ) {
    throw new InvalidIdempotencyKeyError();
  }

  const fingerprint = createHash("sha256")
    .update(IDEMPOTENCY_KEY_FINGERPRINT_DOMAIN, "utf8")
    .update("\0", "utf8")
    .update(rawHeaderValue, "ascii")
    .digest("hex");

  return `v1:${fingerprint}`;
}
