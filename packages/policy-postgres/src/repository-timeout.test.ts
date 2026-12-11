import { afterEach, describe, expect, it, vi } from "vitest";
import { PolicyIdempotencyReservationWaitTimeout } from "@agenttrust/policy-management";
import { Pool, type PoolClient } from "pg";
import {
  createPolicyPostgresRepository,
  PolicyPostgresUnavailable,
} from "./index.js";

type SyntheticPostgresError = {
  code: string;
  routine?: unknown;
  severity?: string;
};

async function attemptReservationWithError(
  insertError: SyntheticPostgresError,
): Promise<{ error: unknown; queries: string[]; released: boolean }> {
  const queries: string[] = [];
  let released = false;
  const client = {
    query: vi.fn(async (query: string) => {
      queries.push(query);
      if (query.startsWith("SELECT m.role")) {
        return { rows: [{ role: "owner" }], rowCount: 1 };
      }
      if (query.includes("INSERT INTO policy_create_idempotency")) {
        throw insertError;
      }
      return { rows: [], rowCount: 1 };
    }),
    release: vi.fn(() => {
      released = true;
    }),
    on: vi.fn(),
    off: vi.fn(),
  } as unknown as PoolClient;
  const connectSpy = vi
    .spyOn(Pool.prototype, "connect")
    .mockImplementation(async () => client);
  const repository = createPolicyPostgresRepository({
    connectionString: "postgresql://test:test@127.0.0.1:5432/test",
    maxConnections: 1,
  });

  let error: unknown;
  try {
    await repository.transact(async (transaction) => {
      await transaction.getActiveMembershipForAuthorization(
        "identity-test",
        "tenant-test",
      );
      await transaction.attemptPolicyCreateIdempotencyReservation(
        {
          keyFingerprint: `v1:${"a".repeat(64)}`,
          requestDigest: Buffer.alloc(32).toString("base64url"),
          hmacKeyId: "test-key",
        },
        250,
      );
    });
  } catch (caught) {
    error = caught;
  } finally {
    await repository.close();
    connectSpy.mockRestore();
  }

  return { error, queries, released };
}

describe("policy create reservation timeout diagnostics", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("accepts the PostgreSQL 17 timeout diagnostic regardless of localized severity", async () => {
    const result = await attemptReservationWithError({
      code: "55P03",
      routine: "ProcessInterrupts",
      severity: "ERREUR",
    });

    expect(result.error).toBeInstanceOf(
      PolicyIdempotencyReservationWaitTimeout,
    );
    expect(result.queries).toContain("ROLLBACK");
    expect(result.queries).not.toContain("COMMIT");
    expect(result.released).toBe(true);
  });

  it.each([
    ["missing routine metadata", { code: "55P03", severity: "ERROR" }],
    [
      "unexpected trigger routine",
      { code: "55P03", routine: "exec_stmt_raise", severity: "ERROR" },
    ],
    ["malformed routine metadata", { code: "55P03", routine: 17 }],
  ])(
    "%s fails closed as a sanitized database failure",
    async (_, diagnostic) => {
      const result = await attemptReservationWithError(diagnostic);

      expect(result.error).toBeInstanceOf(PolicyPostgresUnavailable);
      expect(result.queries).toContain("ROLLBACK");
      expect(result.queries).not.toContain("COMMIT");
      expect(result.released).toBe(true);
    },
  );
});
