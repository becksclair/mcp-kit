# Agent instructions

Read [CONTRIBUTING.md](CONTRIBUTING.md) before editing code.

## Key rules

- Keep modules small, opt-in, and composable. Do not introduce ORMs, native SQLite addons (`better-sqlite3`), or tool-definition DSLs—use Node's built-in `node:sqlite`.
- Preserve the dependency boundary enforced in `.oxlintrc.json`: `src/auth/grants.ts`, `src/auth/static-keys.ts`, and `src/auth/verifier.ts` must not import from `http.ts`, `events.ts`, `widget.ts`, or `headless-auth.ts`.
- Never persist raw authorization codes, access tokens, refresh tokens, or static API keys in SQLite—store SHA-256 digests only.
- Preserve semantic spacing conventions (`CONTRIBUTING.md#semantic-spacing`).

## Verification

Run before finishing any change:

```bash
bun run fmt
bun run verify
```
