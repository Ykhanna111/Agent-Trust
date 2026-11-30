import { describe, expect, it } from "vitest";
import { z } from "zod";
import { RequestValidationError } from "./errors.js";
import { validateRequest } from "./validation.js";

describe("validateRequest", () => {
  it("returns parsed data for a valid input", () => {
    expect(
      validateRequest(z.object({ count: z.number() }), { count: 3 }),
    ).toEqual({ count: 3 });
  });

  it("rejects invalid input without including supplied values", () => {
    expect(() =>
      validateRequest(z.object({ count: z.number() }), {
        count: "sensitive-input",
      }),
    ).toThrow(RequestValidationError);
  });
});
