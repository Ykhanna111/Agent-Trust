export class PolicyPostgresUnavailable extends Error {
  readonly code = "PERSISTENCE_UNAVAILABLE";

  constructor() {
    super("Policy persistence is unavailable.");
    this.name = "PolicyPostgresUnavailable";
  }
}
