import { createHmac, timingSafeEqual } from "node:crypto";

export const HMAC_REQUEST_DIGEST_DOMAIN =
  "agenttrust/request-digest/hmac-sha256/v1";
export const HMAC_KEY_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export type HmacKeyRingConfig = {
  currentKeyId: string;
  keys: ReadonlyArray<{
    id: string;
    secret: Buffer;
  }>;
};

export interface HmacKeyRing {
  readonly currentKeyId: string;
  generateDigest(canonicalRequest: string, operation: string): HmacDigest;
  verifyDigest(
    digest: HmacDigest,
    canonicalRequest: string,
    operation: string,
  ): "MATCH" | "MISMATCH" | "UNAVAILABLE";
}

export type HmacDigest = {
  keyId: string;
  digest: string;
};

export class HmacKeyRingConfigError extends Error {
  constructor() {
    super("Invalid HMAC key-ring configuration.");
    this.name = "HmacKeyRingConfigError";
  }
}

export class HmacDigestUnavailableError extends Error {
  constructor() {
    super("An HMAC key is unavailable.");
    this.name = "HmacDigestUnavailableError";
  }
}

export function requireHmacKeyRing(
  keyRing: HmacKeyRing | undefined,
): HmacKeyRing {
  if (keyRing === undefined) {
    throw new HmacDigestUnavailableError();
  }
  return keyRing;
}

export function generateRequestDigest(
  keyRing: HmacKeyRing | undefined,
  canonicalRequest: string,
  operation: string,
): HmacDigest {
  return requireHmacKeyRing(keyRing).generateDigest(
    canonicalRequest,
    operation,
  );
}

export function parseBase64UrlSecret(value: unknown): Buffer {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value)
  ) {
    throw new HmacKeyRingConfigError();
  }
  let secret: Buffer;
  try {
    secret = Buffer.from(value, "base64url");
  } catch {
    throw new HmacKeyRingConfigError();
  }
  if (secret.length < 32 || secret.toString("base64url") !== value) {
    throw new HmacKeyRingConfigError();
  }
  return secret;
}

export function createHmacKeyRing(config: unknown): HmacKeyRing {
  if (typeof config !== "object" || config === null) {
    throw new HmacKeyRingConfigError();
  }
  const candidate = config as {
    currentKeyId?: unknown;
    keys?: unknown;
  };
  if (
    typeof candidate.currentKeyId !== "string" ||
    !HMAC_KEY_ID_PATTERN.test(candidate.currentKeyId) ||
    !Array.isArray(candidate.keys)
  ) {
    throw new HmacKeyRingConfigError();
  }

  const keys = new Map<string, Buffer>();
  for (const item of candidate.keys) {
    if (typeof item !== "object" || item === null) {
      throw new HmacKeyRingConfigError();
    }
    const key = item as { id?: unknown; secret?: unknown };
    if (
      typeof key.id !== "string" ||
      !HMAC_KEY_ID_PATTERN.test(key.id) ||
      keys.has(key.id)
    ) {
      throw new HmacKeyRingConfigError();
    }
    keys.set(key.id, parseBase64UrlSecret(key.secret));
  }
  if (!keys.has(candidate.currentKeyId)) {
    throw new HmacKeyRingConfigError();
  }

  const ring: HmacKeyRing = {
    currentKeyId: candidate.currentKeyId,
    generateDigest(canonicalRequest, operation) {
      const secret = keys.get(ring.currentKeyId);
      if (secret === undefined) {
        throw new HmacDigestUnavailableError();
      }
      return {
        keyId: ring.currentKeyId,
        digest: createRequestDigest(
          secret,
          ring.currentKeyId,
          operation,
          canonicalRequest,
        ),
      };
    },
    verifyDigest(digest, canonicalRequest, operation) {
      if (
        typeof digest !== "object" ||
        digest === null ||
        typeof digest.keyId !== "string" ||
        !HMAC_KEY_ID_PATTERN.test(digest.keyId) ||
        typeof digest.digest !== "string" ||
        !/^[A-Za-z0-9_-]{43}$/.test(digest.digest)
      ) {
        return "MISMATCH";
      }
      const actual = Buffer.from(digest.digest, "base64url");
      if (
        actual.length !== 32 ||
        actual.toString("base64url") !== digest.digest
      ) {
        return "MISMATCH";
      }

      const secret = keys.get(digest.keyId);
      if (secret === undefined) {
        return "UNAVAILABLE";
      }
      const expected = createRequestDigest(
        secret,
        digest.keyId,
        operation,
        canonicalRequest,
      );
      const expectedBytes = Buffer.from(expected, "base64url");
      if (!timingSafeEqual(actual, expectedBytes)) {
        return "MISMATCH";
      }
      return "MATCH";
    },
  };
  return ring;
}

function createRequestDigest(
  secret: Buffer,
  keyId: string,
  operation: string,
  canonicalRequest: string,
): string {
  const hmac = createHmac("sha256", secret);
  hmac.update(HMAC_REQUEST_DIGEST_DOMAIN, "utf8");
  hmac.update("\0", "utf8");
  hmac.update(operation, "utf8");
  hmac.update("\0", "utf8");
  hmac.update(keyId, "utf8");
  hmac.update("\0", "utf8");
  hmac.update(canonicalRequest, "utf8");
  return hmac.digest("base64url");
}
