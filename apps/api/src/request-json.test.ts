import { describe, expect, it } from "vitest";
import canonicalize from "canonicalize";
import type { PolicyActionInput } from "@agenttrust/policy-management";
import {
  assertNoDuplicateJsonProperties,
  API_REQUEST_BODY_LIMIT_BYTES,
  DuplicateJsonPropertyError,
  InvalidPolicyJsonError,
  parsePolicyCreateJson,
  parsePolicyCreateJsonBytes,
  RequestBodyTooLargeError,
} from "./request-json.js";
import { canonicalizePolicyCreateCommand } from "./request-canonicalization.js";
import { createHmacKeyRing, generateRequestDigest } from "./hmac-key-ring.js";

const validCommand: PolicyActionInput = {
  name: "Test policy",
  description: "Unicode policy: \u4e16\u754c",
  rules: [
    {
      ruleId: "deny-records",
      effect: "DENY",
      priority: 100,
      match: {
        agentIds: ["agent-a", "agent-b"],
        toolNames: ["records"],
        operations: ["read"],
      },
    },
  ],
};

describe("strict policy-create JSON parsing", () => {
  it("rejects same-value and different-value duplicates at top level", () => {
    expect(() =>
      parsePolicyCreateJson('{"name":"P","name":"P","rules":[]}'),
    ).toThrow(DuplicateJsonPropertyError);
    expect(() =>
      parsePolicyCreateJson('{"name":"P","name":"Q","rules":[]}'),
    ).toThrow(DuplicateJsonPropertyError);
  });

  it("rejects identical duplicate properties in rules and selectors", () => {
    expect(() =>
      parsePolicyCreateJson(
        '{"name":"P","rules":[{"ruleId":"r","ruleId":"r","effect":"DENY","priority":1,"match":{"agentIds":["a"]}}]}',
      ),
    ).toThrow(DuplicateJsonPropertyError);
    expect(() =>
      parsePolicyCreateJson(
        '{"name":"P","rules":[{"ruleId":"r","effect":"DENY","priority":1,"match":{"agentIds":["a"],"agentIds":["a"]}}]}',
      ),
    ).toThrow(DuplicateJsonPropertyError);
  });

  it("rejects escaped duplicate property names even when values are identical", () => {
    expect(() =>
      parsePolicyCreateJson('{"name":"P","\\u006eame":"P","rules":[]}'),
    ).toThrow(DuplicateJsonPropertyError);
  });

  it("rejects duplicates at multiple levels, including inside arrays", () => {
    expect(() =>
      assertNoDuplicateJsonProperties(
        '{"outer":{"same":1,"same":1},"items":[{"ok":true,"ok":true}]}',
      ),
    ).toThrow(DuplicateJsonPropertyError);
  });

  it("accepts escaped quote and backslash names and distinct Unicode names", () => {
    expect(() =>
      assertNoDuplicateJsonProperties(
        String.raw`{"a\"b":1,"a\\b":2,"\u00e9":3,"e\u0301":4}`,
      ),
    ).not.toThrow();
    expect(() =>
      assertNoDuplicateJsonProperties(
        '[null,true,false,0,-0,1.0,1e2,"x",{},[]]',
      ),
    ).not.toThrow();
  });

  it("parses valid policy JSON and rejects malformed, trailing, and invalid numeric JSON", () => {
    expect(parsePolicyCreateJson(JSON.stringify(validCommand))).toEqual(
      validCommand,
    );
    expect(() => parsePolicyCreateJson('{"name":')).toThrow(
      InvalidPolicyJsonError,
    );
    expect(() => parsePolicyCreateJson('{"name":"P","rules":[]} true')).toThrow(
      InvalidPolicyJsonError,
    );
    expect(() =>
      parsePolicyCreateJson(
        '{"name":"P","rules":[{"ruleId":"r","effect":"DENY","priority":01,"match":{}}]}',
      ),
    ).toThrow(InvalidPolicyJsonError);
    expect(() =>
      parsePolicyCreateJson(
        '{"name":"P","rules":[{"ruleId":"r","effect":"DENY","priority":9007199254740993,"match":{}}]}',
      ),
    ).toThrow(InvalidPolicyJsonError);
    expect(() =>
      parsePolicyCreateJson(
        '{"name":"P","rules":[{"ruleId":"r","effect":"DENY","priority":1.00000000000000001,"match":{}}]}',
      ),
    ).toThrow(InvalidPolicyJsonError);
  });

  it("rejects unknown fields and invalid policy commands", () => {
    expect(() =>
      parsePolicyCreateJson('{"name":"one","rules":[],"unexpected":true}'),
    ).toThrow(InvalidPolicyJsonError);
    expect(() => parsePolicyCreateJson('{"name":"","rules":[]}')).toThrow(
      InvalidPolicyJsonError,
    );
  });

  it("uses UTF-8 byte length and rejects oversized input", () => {
    const oversized = " ".repeat(API_REQUEST_BODY_LIMIT_BYTES + 1);
    expect(() => parsePolicyCreateJson(oversized)).toThrow(
      RequestBodyTooLargeError,
    );
  });

  it("rejects malformed UTF-8 bytes before decoding can replace them", () => {
    expect(() => parsePolicyCreateJsonBytes(Buffer.from([0xff]))).toThrow(
      InvalidPolicyJsonError,
    );
  });
});

describe("RFC 8785 policy canonicalization", () => {
  it("canonicalizes property reordering identically", () => {
    const reversed = {
      rules: validCommand.rules,
      description: validCommand.description,
      name: validCommand.name,
    };
    expect(canonicalizePolicyCreateCommand(validCommand)).toBe(
      canonicalizePolicyCreateCommand(reversed),
    );
  });

  it("preserves array order and separates semantically different commands", () => {
    const reordered: PolicyActionInput = {
      ...validCommand,
      rules: [
        {
          ...validCommand.rules[0]!,
          match: {
            ...validCommand.rules[0]!.match,
            agentIds: ["agent-b", "agent-a"],
          },
        },
      ],
    };
    const different = { ...validCommand, name: "Another policy" };
    const original = canonicalizePolicyCreateCommand(validCommand);
    expect(canonicalizePolicyCreateCommand(reordered)).not.toBe(original);
    expect(canonicalizePolicyCreateCommand(different)).not.toBe(original);
  });

  it("supports Unicode and RFC 8785 numeric serialization boundaries", () => {
    const canonical = canonicalizePolicyCreateCommand(validCommand);
    expect(canonical).toContain("\u4e16\u754c");
    expect(
      canonicalizePolicyCreateCommand({
        ...validCommand,
        name: "\u00e9",
      }),
    ).not.toBe(
      canonicalizePolicyCreateCommand({
        ...validCommand,
        name: "e\u0301",
      }),
    );
    expect(canonicalize({ value: 333333333.3333333 })).toBe(
      '{"value":333333333.3333333}',
    );
    expect(canonicalize({ value: 1e30 })).toBe('{"value":1e+30}');
  });

  it("leaves omitted optional description distinct from an explicit description", () => {
    const omitted = canonicalizePolicyCreateCommand({
      name: "Policy",
      rules: [],
    });
    const explicit = canonicalizePolicyCreateCommand({
      name: "Policy",
      description: "",
      rules: [],
    });
    expect(explicit).not.toBe(omitted);
  });

  it("rejects non-plain objects, unsupported values, and invalid schemas", () => {
    class PolicyInput {
      name = "P";
      rules: PolicyActionInput["rules"] = [];
    }

    for (const invalid of [
      { ...validCommand, description: new Date("2026-01-01T00:00:00Z") },
      new PolicyInput(),
      { ...validCommand, description: undefined },
      { ...validCommand, description: () => "unsupported" },
      { ...validCommand, description: Number.POSITIVE_INFINITY },
      {
        ...validCommand,
        rules: [
          {
            ...validCommand.rules[0]!,
            match: { agentIds: [new Date("2026-01-01T00:00:00Z")] },
          },
        ],
      },
      { ...validCommand, unexpected: true },
      null,
    ]) {
      expect(() => canonicalizePolicyCreateCommand(invalid)).toThrow(
        "Request could not be canonicalized.",
      );
    }
  });

  it("runs raw JSON through parsing, validation, canonicalization, and HMAC", () => {
    const ring = createHmacKeyRing({
      currentKeyId: "test-key-v1",
      keys: [
        {
          id: "test-key-v1",
          secret: Buffer.alloc(32, 42).toString("base64url"),
        },
      ],
    });
    const first = parsePolicyCreateJson(
      '{"name":"Pipeline","rules":[{"ruleId":"r","effect":"DENY","priority":1,"match":{}}]}',
    );
    const equivalent = parsePolicyCreateJson(
      '{"rules":[{"match":{},"priority":1.0,"effect":"DENY","ruleId":"r"}],"name":"Pipeline"}',
    );
    const different = parsePolicyCreateJson(
      '{"name":"Pipeline changed","rules":[{"ruleId":"r","effect":"DENY","priority":1,"match":{}}]}',
    );

    const firstDigest = generateRequestDigest(
      ring,
      canonicalizePolicyCreateCommand(first),
      "policy.create.v1",
    );
    expect(
      generateRequestDigest(
        ring,
        canonicalizePolicyCreateCommand(equivalent),
        "policy.create.v1",
      ),
    ).toEqual(firstDigest);
    expect(
      generateRequestDigest(
        ring,
        canonicalizePolicyCreateCommand(different),
        "policy.create.v1",
      ),
    ).not.toEqual(firstDigest);
  });
});
