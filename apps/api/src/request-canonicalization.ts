import canonicalize from "canonicalize";
import { PolicyActionInputSchema } from "@agenttrust/policy-management";

export class CanonicalizationError extends Error {
  constructor() {
    super("Request could not be canonicalized.");
    this.name = "CanonicalizationError";
  }
}

function assertPlainJson(value: unknown, seen = new WeakSet<object>()): void {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CanonicalizationError();
    }
    return;
  }
  if (
    value === undefined ||
    typeof value === "function" ||
    typeof value === "symbol"
  ) {
    throw new CanonicalizationError();
  }
  if (typeof value === "bigint") {
    throw new CanonicalizationError();
  }
  if (typeof value !== "object") {
    throw new CanonicalizationError();
  }
  if (seen.has(value)) {
    throw new CanonicalizationError();
  }
  seen.add(value);

  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) {
      throw new CanonicalizationError();
    }
    const ownKeys = Reflect.ownKeys(value);
    if (ownKeys.length !== value.length + 1 || !ownKeys.includes("length")) {
      throw new CanonicalizationError();
    }
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (
        descriptor === undefined ||
        !descriptor.enumerable ||
        !("value" in descriptor)
      ) {
        throw new CanonicalizationError();
      }
      assertPlainJson(descriptor.value, seen);
    }
    return;
  }

  if (Object.getPrototypeOf(value) !== Object.prototype) {
    throw new CanonicalizationError();
  }
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string") {
      throw new CanonicalizationError();
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (
      descriptor === undefined ||
      !descriptor.enumerable ||
      !("value" in descriptor)
    ) {
      throw new CanonicalizationError();
    }
    assertPlainJson(descriptor.value, seen);
  }
}

function copyToSafeJsonValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    const copy: unknown[] = [];
    for (const item of value) {
      copy.push(copyToSafeJsonValue(item));
    }
    Object.setPrototypeOf(copy, null);
    return copy;
  }

  const copy = Object.create(null) as Record<string, unknown>;
  for (const [key, item] of Object.entries(value)) {
    Object.defineProperty(copy, key, {
      configurable: true,
      enumerable: true,
      value: copyToSafeJsonValue(item),
      writable: true,
    });
  }
  return copy;
}

export function canonicalizePolicyCreateCommand(input: unknown): string {
  try {
    assertPlainJson(input);
    const validated = PolicyActionInputSchema.safeParse(input);
    if (!validated.success) {
      throw new CanonicalizationError();
    }
    assertPlainJson(validated.data);
    const canonical = canonicalize(copyToSafeJsonValue(validated.data));
    if (canonical === undefined) {
      throw new CanonicalizationError();
    }
    return canonical;
  } catch {
    throw new CanonicalizationError();
  }
}
