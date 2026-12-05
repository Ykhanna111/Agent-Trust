import { describe, expect, it } from "vitest";
import {
  createHmacKeyRing,
  HmacDigestUnavailableError,
  HmacKeyRingConfigError,
  generateRequestDigest,
  parseBase64UrlSecret,
  requireHmacKeyRing,
} from "./hmac-key-ring.js";
import { ConfigurationError, loadConfig } from "./config.js";

function testSecret(seed: number): string {
  return Buffer.alloc(32, seed).toString("base64url");
}

describe("HMAC key ring", () => {
  it("generates stable versioned digests and detects mismatches", () => {
    const ring = createHmacKeyRing({
      currentKeyId: "key-2026-01",
      keys: [{ id: "key-2026-01", secret: testSecret(17) }],
    });
    const first = ring.generateDigest(
      '{"name":"A","rules":[]}',
      "policy.create.v1",
    );
    const second = ring.generateDigest(
      '{"name":"A","rules":[]}',
      "policy.create.v1",
    );
    expect(first).toEqual(second);
    expect(first.keyId).toBe("key-2026-01");
    expect(first.digest).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(
      ring.verifyDigest(first, '{"name":"B","rules":[]}', "policy.create.v1"),
    ).toBe("MISMATCH");
    expect(
      ring.verifyDigest(first, '{"name":"A","rules":[]}', "policy.create.v1"),
    ).toBe("MATCH");
    for (const digest of [
      `${first.digest}!`,
      `${first.digest}=`,
      `${first.digest}$`,
      `${first.digest} `,
      first.digest.slice(1),
      `${first.digest}a`,
    ]) {
      expect(
        ring.verifyDigest(
          { ...first, digest },
          '{"name":"A","rules":[]}',
          "policy.create.v1",
        ),
      ).toBe("MISMATCH");
    }
    expect(
      ring.verifyDigest(
        null as unknown as typeof first,
        '{"name":"A","rules":[]}',
        "policy.create.v1",
      ),
    ).toBe("MISMATCH");
  });

  it("returns unavailable for historical keys absent from the ring", () => {
    const ring = createHmacKeyRing({
      currentKeyId: "key-v2",
      keys: [{ id: "key-v2", secret: testSecret(18) }],
    });
    expect(
      ring.verifyDigest(
        { keyId: "key-v1", digest: Buffer.alloc(32, 0).toString("base64url") },
        '{"name":"A","rules":[]}',
        "policy.create.v1",
      ),
    ).toBe("UNAVAILABLE");
    expect(() =>
      requireHmacKeyRing(undefined).verifyDigest(
        { keyId: "key-v1", digest: Buffer.alloc(32, 0).toString("base64url") },
        '{"name":"A","rules":[]}',
        "policy.create.v1",
      ),
    ).toThrow(HmacDigestUnavailableError);
  });

  it("rejects malformed key-ring configuration", () => {
    expect(() =>
      createHmacKeyRing({ currentKeyId: "missing", keys: [] }),
    ).toThrow(HmacKeyRingConfigError);
    expect(() =>
      createHmacKeyRing({
        currentKeyId: "key",
        keys: [
          { id: "key", secret: testSecret(19) },
          { id: "key", secret: testSecret(20) },
        ],
      }),
    ).toThrow(HmacKeyRingConfigError);
    expect(() => parseBase64UrlSecret("too-short")).toThrow(
      HmacKeyRingConfigError,
    );
    expect(() =>
      parseBase64UrlSecret(Buffer.alloc(31, 1).toString("base64url")),
    ).toThrow(HmacKeyRingConfigError);
    expect(() =>
      createHmacKeyRing({
        currentKeyId: "invalid.id",
        keys: [{ id: "invalid.id", secret: testSecret(21) }],
      }),
    ).toThrow(HmacKeyRingConfigError);
    expect(() =>
      createHmacKeyRing({
        currentKeyId: "current",
        keys: [
          { id: "current", secret: testSecret(21) },
          { id: "historical", secret: "invalid+/secret=" },
        ],
      }),
    ).toThrow(HmacKeyRingConfigError);
  });

  it("keeps key-ring configuration optional before integration", () => {
    const config = loadConfig({});
    expect(config.hmacKeyRing).toBeUndefined();
    expect(() => requireHmacKeyRing(config.hmacKeyRing)).toThrow(
      HmacDigestUnavailableError,
    );
    expect(() =>
      generateRequestDigest(
        config.hmacKeyRing,
        '{"name":"A","rules":[]}',
        "policy.create.v1",
      ),
    ).toThrow(HmacDigestUnavailableError);
  });

  it("rejects partial or invalid runtime configuration without exposing secrets", () => {
    const secret = testSecret(21);
    const config = loadConfig({
      HMAC_CURRENT_KEY_ID: "key-v1",
      HMAC_KEYS_JSON: JSON.stringify([{ id: "key-v1", secret }]),
    });
    expect(config.hmacKeyRing?.currentKeyId).toBe("key-v1");
    expect(JSON.stringify(config)).not.toContain(secret);

    expect(() => loadConfig({ HMAC_CURRENT_KEY_ID: "key-v1" })).toThrow(
      ConfigurationError,
    );
    expect(() => loadConfig({ HMAC_KEYS_JSON: "[]" })).toThrow(
      ConfigurationError,
    );
    expect(() =>
      loadConfig({
        HMAC_CURRENT_KEY_ID: "missing",
        HMAC_KEYS_JSON: JSON.stringify([{ id: "other", secret }]),
      }),
    ).toThrow(ConfigurationError);
    try {
      loadConfig({
        HMAC_CURRENT_KEY_ID: "key-v1",
        HMAC_KEYS_JSON: JSON.stringify([{ id: "key-v1", secret: "bad" }]),
      });
    } catch (error) {
      expect(error).toBeInstanceOf(ConfigurationError);
      expect(String(error)).not.toContain("bad");
    }
  });
});
