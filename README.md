# AgentTrust

**Security & Governance Infrastructure for AI Agents**

Discover safely. Delegate confidently. Execute securely.

AgentTrust is being built as a platform for discovering and registering AI
agents, establishing identity and provenance, understanding capabilities and
permissions, evaluating evidence-based security policies, and governing agent
activity. The repository currently contains the initial engineering foundation;
it does not yet implement these product capabilities.

## Requirements

- Node.js 24 or newer
- pnpm 12.16.1

## Local development

```sh
pnpm install
cp .env.example .env
pnpm dev
```

The web application runs at <http://localhost:3000>. The API runs at
<http://127.0.0.1:3001>; its `/health` endpoint reports only the API process
status.

See [local setup](docs/development/local-setup.md) for all commands and
configuration details, and [the architecture overview](docs/architecture/system-overview.md)
for the current system boundaries.

## Project status

This is the actual AgentTrust product repository, not a separate demo or
hackathon implementation. The [phase tracker](docs/roadmap/phase-tracker.md)
records the current development status.
