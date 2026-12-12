# Contributing to `@heliasar/mcp-kit`

## Semantic spacing

Group adjacent lines that serve one purpose. Leave one blank line when the responsibility changes.

In a handler, separate input parsing, state access, and response construction. In configuration, keep related keys together. Apply the same principle to declarations, tests, and markup.

## Shared capabilities

Keep helpers that serve only one server in that server. Design shared modules so callers can opt in independently and compose them directly. Give each kind of durable state one owner.

Test new behavior through the public API at the boundary it uses, such as a SQLite database, an HTTP listener, or the Oxlint CLI.
