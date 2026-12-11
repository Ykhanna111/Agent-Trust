import { describe, expect, it } from "vitest";
import { ConfigurationError, loadConfig } from "./config.js";

describe("loadConfig", () => {
  it("applies safe local defaults", () => {
    expect(loadConfig({})).toEqual({
      host: "127.0.0.1",
      port: 3001,
    });
  });

  it("requires an explicit positive bounded idempotency wait when configured", () => {
    expect(
      loadConfig({ IDEMPOTENCY_RESERVATION_WAIT_MS: "25" })
        .idempotencyReservationWaitMilliseconds,
    ).toBe(25);
    for (const invalid of ["", "0", "-1", "25ms", "2147483648"]) {
      expect(() =>
        loadConfig({ IDEMPOTENCY_RESERVATION_WAIT_MS: invalid }),
      ).toThrow(ConfigurationError);
    }
  });

  it("rejects invalid configuration without exposing supplied values", () => {
    expect(() => loadConfig({ API_PORT: "not-a-port" })).toThrow(
      ConfigurationError,
    );
    expect(() => loadConfig({ API_PORT: "not-a-port" })).toThrow(
      "Check API_HOST, API_PORT, and NODE_ENV",
    );
  });
});
