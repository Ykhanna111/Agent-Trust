import { describe, expect, it } from "vitest";
import { ConfigurationError, loadConfig } from "./config.js";

describe("loadConfig", () => {
  it("applies safe local defaults", () => {
    expect(loadConfig({})).toEqual({
      host: "127.0.0.1",
      port: 3001,
    });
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
