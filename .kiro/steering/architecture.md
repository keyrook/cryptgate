---
inclusion: fileMatch
fileMatchPattern: "**/*.{ts,tsx,json}"
---

# Engineering Conventions

- Keep security logic pure and dependency-free inside `packages/engine/src/` so Node tests, CLI scripts, the Kiro Crew UI bundle, and the browser app share the same implementation.
- Return structured `GateEvaluation` objects with explicit verdicts (`ALLOWED`, `BLOCKED`, `PENDING_APPROVAL`, `REDACTED`), machine-readable `reasonCode`, and per-stage trace records.
- Keep integration boundaries clear: CryptGate integrates with `@keyrook/passhold-cli` as an external public runtime and never embeds server internals.
- Run `npm test` and `npm run typecheck` after any change in `packages/engine/src/`.
