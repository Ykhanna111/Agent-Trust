# Contributing

## Before opening a change

1. Install the pinned toolchain and dependencies with `pnpm install`.
2. Keep changes focused on the current development phase; do not add simulated
   security behavior or claim unavailable capabilities.
3. Run `pnpm format:check`, `pnpm lint`, `pnpm typecheck`, `pnpm test`, and
   `pnpm build` for changes that affect the corresponding code.
4. Update directly related documentation when behavior or architecture changes.

## Engineering conventions

- Use TypeScript with strict compiler options.
- Keep application-specific code in `apps/` and reusable contracts in
  `packages/`.
- Validate untrusted inputs at boundaries and return safe, explicit errors.
- Never commit credentials, private keys, tokens, or populated environment
  files. Use placeholders in `.env.example`.
- Do not log request bodies, secrets, or sensitive configuration values.
- Add dependencies only when required and declare them in the workspace that
  uses them.

Pull requests should describe the change, list validation performed, and call
out any checks not run.
