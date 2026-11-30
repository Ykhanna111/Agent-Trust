export class AuthenticationRejected extends Error {
  constructor() {
    super("Authentication is required.");
    this.name = "AuthenticationRejected";
  }
}

export class AuthenticationUnavailable extends Error {
  constructor() {
    super("Authentication is unavailable.");
    this.name = "AuthenticationUnavailable";
  }
}
