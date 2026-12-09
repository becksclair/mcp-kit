# Contributing to `@heliasar/mcp-kit`

Keep this library small, composable, and boring. Every module exists because multiple MCP servers needed the exact same hardened plumbing. Do not add framework inversion of control, tool-definition DSLs, ORMs, or native C++ addons.

## Repository layout & dependency direction

```
oxlint/
  semantic-spacing.mjs        Shared Oxlint JS plugin (exported as @heliasar/mcp-kit/oxlint-spacing)
  semantic-spacing.test.mjs   Plugin unit tests running the real oxlint binary
src/
  auth/
    grants.ts                 node:sqlite OAuth 2.1 grant/client/token store (leaf)
    static-keys.ts            node:sqlite static API key store + verifier (leaf)
    verifier.ts               External JWT verifier, verifier composition, RFC 9728 router (leaf)
    oauth.ts                  Embedded OAuth 2.1 authorization server Express router
    index.ts                  Auth subpath barrel
  headless-auth.ts            Loopback OAuth 2.1 + DCR + PKCE minting & atomic Hermes file writer
  widget.ts                   Stale entry-asset remap, dual CSP metadata, static widget router
  events.ts                   2026-07-28 MCP Events JSON-RPC interceptor & webhook verification echo
  http.ts                     Express 5 + stateless Streamable HTTP MCP server shell
  index.ts                    Top-level re-export barrel
```

**Dependency direction (enforced by `.oxlintrc.json`):**

- `src/auth/grants.ts`, `src/auth/static-keys.ts`, and `src/auth/verifier.ts` are **leaf modules**. They must never import from `http.ts`, `events.ts`, `widget.ts`, or `headless-auth.ts`.
- `src/http.ts` composes `src/auth/*`, and callers optionally compose `src/widget.ts` and `src/events.ts` through `configureApp` and `interceptRpc`.

## Adding a new capability

1. Decide whether the capability belongs in an existing subpath or warrants a new subpath export in `package.json`. If a helper only serves one server, keep it in that server.
2. Keep durable state owned by one module (e.g., `OAuthGrantsStore` owns OAuth SQLite tables; `StaticKeyStore` owns static keys). Always hash secrets with SHA-256 before writing to SQLite.
3. Add or extend a focused test file that exercises the public export through its real boundary (real `node:sqlite`, real Express HTTP listener, or real `oxlint` CLI).
4. Export the new public API from its subpath entry and `src/index.ts`, then run `bun run fmt && bun run verify`.

## Format and verification

```bash
bun run fmt     # Autofix oxlint spacing/lint issues and format with oxfmt
bun run verify  # Format check, oxlint, tsc --noEmit, tsc build, and all tests
```

`bun run verify` must leave tracked files and `bun.lock` unchanged.

## Semantic spacing

Group adjacent lines that serve one purpose, and leave one blank line where the reader moves to a different responsibility—across declarations, control flow, tests, markup, and configuration.

- **Enforced and autofixed by `bun run fmt` (`oxlint/semantic-spacing.mjs`):**
  - `spacing/guard-gap`: one blank line after a guard clause (`if (...) return|throw|break|continue`) before the non-guard code it protects, while keeping consecutive guards grouped.
  - `spacing/assertion-gap`: one blank line separating test assertion runs (`expect(...)` or imported `node:assert` calls) from setup/action before them and subsequent steps after them.
  - `spacing/jsx-region-spacing`: one blank line between distinct JSX structural regions (`<header>`, `<form>`, `<section>`, `<main>`, etc.) and feedback blocks (`role="alert"` / `role="status"`).
- **Left to author judgment (preserved by `oxfmt`):**
  - Separating distinct phases inside a handler (e.g., parsing inputs, querying state, formatting a response) or grouping related configuration keys.

Worked examples:

- Guard separation in [src/auth/verifier.ts](src/auth/verifier.ts) (`composeTokenVerifiers` and `createExternalJwtVerifier` keep validation guards grouped, followed by one blank line before the fallback or verified return).
- Setup / assertion separation in [src/auth/auth.test.ts](src/auth/auth.test.ts) (each arrange/act block is followed by a blank line before the contiguous `assert.*` block).
