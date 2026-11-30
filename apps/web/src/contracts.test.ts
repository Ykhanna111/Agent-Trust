import { describe, expect, it } from "vitest";
import { HealthResponseSchema } from "@agenttrust/contracts";

describe("shared contracts workspace dependency", () => {
  it("can validate the API health response shape", () => {
    expect(HealthResponseSchema.parse({ status: "ok" })).toEqual({
      status: "ok",
    });
  });
});
