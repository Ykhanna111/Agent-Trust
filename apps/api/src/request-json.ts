import {
  isSafeNumber,
  parse,
  type OnDuplicateKey,
  type NumberParser,
} from "lossless-json";
import {
  PolicyActionInputSchema,
  type PolicyActionInput,
} from "@agenttrust/policy-management";

export const API_REQUEST_BODY_LIMIT_BYTES = 1_048_576;

export class DuplicateJsonPropertyError extends Error {
  constructor() {
    super("Duplicate JSON property.");
    this.name = "DuplicateJsonPropertyError";
  }
}

export class InvalidPolicyJsonError extends Error {
  constructor() {
    super("Invalid policy JSON.");
    this.name = "InvalidPolicyJsonError";
  }
}

export class RequestBodyTooLargeError extends Error {
  constructor() {
    super("Request body is too large.");
    this.name = "RequestBodyTooLargeError";
  }
}

const duplicateKeyHandler: OnDuplicateKey = () => {
  throw new DuplicateJsonPropertyError();
};

const safeNumberParser: NumberParser = (value) => {
  if (!isSafeNumber(value)) {
    throw new InvalidPolicyJsonError();
  }
  const number = Number(value);
  if (!Number.isFinite(number)) {
    throw new InvalidPolicyJsonError();
  }
  return number;
};

class DuplicateAwareJsonScanner {
  private position = 0;

  constructor(private readonly text: string) {}

  scan(): void {
    this.skipWhitespace();
    this.scanValue();
    this.skipWhitespace();
    if (this.position !== this.text.length) {
      throw new InvalidPolicyJsonError();
    }
  }

  private scanValue(): void {
    this.skipWhitespace();
    const character = this.text[this.position];
    if (character === "{") {
      this.scanObject();
    } else if (character === "[") {
      this.scanArray();
    } else if (character === '"') {
      this.scanString();
    } else if (character === "t") {
      this.scanLiteral("true");
    } else if (character === "f") {
      this.scanLiteral("false");
    } else if (character === "n") {
      this.scanLiteral("null");
    } else {
      this.scanNumber();
    }
  }

  private scanObject(): void {
    this.position += 1;
    this.skipWhitespace();
    const propertyNames = new Set<string>();
    if (this.consume("}")) {
      return;
    }

    while (true) {
      if (this.text[this.position] !== '"') {
        throw new InvalidPolicyJsonError();
      }
      const propertyName = this.scanString();
      if (propertyNames.has(propertyName)) {
        throw new DuplicateJsonPropertyError();
      }
      propertyNames.add(propertyName);
      this.skipWhitespace();
      this.expect(":");
      this.scanValue();
      this.skipWhitespace();
      if (this.consume("}")) {
        return;
      }
      this.expect(",");
      this.skipWhitespace();
    }
  }

  private scanArray(): void {
    this.position += 1;
    this.skipWhitespace();
    if (this.consume("]")) {
      return;
    }

    while (true) {
      this.scanValue();
      this.skipWhitespace();
      if (this.consume("]")) {
        return;
      }
      this.expect(",");
      this.skipWhitespace();
    }
  }

  private scanString(): string {
    const start = this.position;
    this.expect('"');
    while (this.position < this.text.length) {
      const character = this.text[this.position];
      if (character === '"') {
        this.position += 1;
        try {
          const decoded: unknown = JSON.parse(
            this.text.slice(start, this.position),
          );
          if (typeof decoded !== "string") {
            throw new InvalidPolicyJsonError();
          }
          return decoded;
        } catch {
          throw new InvalidPolicyJsonError();
        }
      }
      if (character === "\\") {
        this.position += 2;
      } else {
        this.position += 1;
      }
    }
    throw new InvalidPolicyJsonError();
  }

  private scanNumber(): void {
    const numberPattern = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
    numberPattern.lastIndex = this.position;
    const number = numberPattern.exec(this.text);
    if (number === null) {
      throw new InvalidPolicyJsonError();
    }
    this.position += number[0].length;
  }

  private scanLiteral(literal: "true" | "false" | "null"): void {
    if (!this.text.startsWith(literal, this.position)) {
      throw new InvalidPolicyJsonError();
    }
    this.position += literal.length;
  }

  private skipWhitespace(): void {
    while (
      this.text[this.position] === " " ||
      this.text[this.position] === "\t" ||
      this.text[this.position] === "\n" ||
      this.text[this.position] === "\r"
    ) {
      this.position += 1;
    }
  }

  private consume(expected: string): boolean {
    if (this.text[this.position] !== expected) {
      return false;
    }
    this.position += 1;
    return true;
  }

  private expect(expected: string): void {
    if (!this.consume(expected)) {
      throw new InvalidPolicyJsonError();
    }
  }
}

export function assertNoDuplicateJsonProperties(rawJson: string): void {
  try {
    new DuplicateAwareJsonScanner(rawJson).scan();
  } catch (error) {
    if (
      error instanceof DuplicateJsonPropertyError ||
      error instanceof InvalidPolicyJsonError
    ) {
      throw error;
    }
    throw new InvalidPolicyJsonError();
  }
}

export function parsePolicyCreateJson(rawUtf8Json: string): PolicyActionInput {
  if (typeof rawUtf8Json !== "string") {
    throw new InvalidPolicyJsonError();
  }
  if (Buffer.byteLength(rawUtf8Json, "utf8") > API_REQUEST_BODY_LIMIT_BYTES) {
    throw new RequestBodyTooLargeError();
  }

  assertNoDuplicateJsonProperties(rawUtf8Json);

  let parsed: unknown;
  try {
    parsed = parse(rawUtf8Json, undefined, {
      parseNumber: safeNumberParser,
      onDuplicateKey: duplicateKeyHandler,
    });
  } catch (error) {
    if (
      error instanceof DuplicateJsonPropertyError ||
      error instanceof InvalidPolicyJsonError
    ) {
      throw error;
    }
    throw new InvalidPolicyJsonError();
  }

  const validated = PolicyActionInputSchema.safeParse(parsed);
  if (!validated.success) {
    throw new InvalidPolicyJsonError();
  }
  return validated.data;
}

export function parsePolicyCreateJsonBytes(
  rawUtf8Json: Uint8Array,
): PolicyActionInput {
  if (rawUtf8Json.byteLength > API_REQUEST_BODY_LIMIT_BYTES) {
    throw new RequestBodyTooLargeError();
  }
  let decoded: string;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(rawUtf8Json);
  } catch {
    throw new InvalidPolicyJsonError();
  }
  return parsePolicyCreateJson(decoded);
}
