import { describe, expect, it } from "vitest";
import {
  AuthenticationConfigurationError,
  parseAuthenticationConfig,
} from "./config.js";

const valid = {
  AUTH_ISSUER: "https://issuer.example.test/",
  AUTH_AUDIENCE: "agenttrust-api",
  AUTH_JWKS_URL: "https://issuer.example.test/.well-known/jwks.json",
};

describe("authentication configuration", () => {
  it("allows auth to remain unconfigured for a public health-only process", () => {
    expect(parseAuthenticationConfig({})).toBeUndefined();
  });

  it("requires complete settings and secure remote endpoints", () => {
    expect(() =>
      parseAuthenticationConfig({ AUTH_ISSUER: valid.AUTH_ISSUER }),
    ).toThrow(AuthenticationConfigurationError);
    expect(() =>
      parseAuthenticationConfig({
        ...valid,
        AUTH_JWKS_URL: "http://jwks.example.test/keys",
      }),
    ).toThrow(AuthenticationConfigurationError);
  });

  it("allows HTTP only for explicit loopback test endpoints", () => {
    const config = parseAuthenticationConfig({
      ...valid,
      AUTH_JWKS_URL: "http://127.0.0.1:8080/jwks",
      AUTH_ALLOW_HTTP_LOCAL_JWKS: "1",
      NODE_ENV: "test",
    });
    expect(config?.jwksUrl.protocol).toBe("http:");
    expect(() =>
      parseAuthenticationConfig({
        ...valid,
        AUTH_JWKS_URL: "http://127.0.0.1:8080/jwks",
        AUTH_ALLOW_HTTP_LOCAL_JWKS: "1",
        NODE_ENV: "production",
      }),
    ).toThrow(AuthenticationConfigurationError);
  });
});
