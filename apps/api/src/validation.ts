import type { z } from "zod";
import { RequestValidationError } from "./errors.js";

export function validateRequest<T>(schema: z.ZodType<T>, input: unknown): T {
  const result = schema.safeParse(input);

  if (!result.success) {
    throw new RequestValidationError();
  }

  return result.data;
}
