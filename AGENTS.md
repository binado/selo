# AGENTS.md

Repo-wide guidance for AI agents. Crate-specific rules live in `crates/<crate>/AGENTS.md`.

- Commits must follow Conventional Commits.
- Keep `README.md` in sync with behavior. Keep the README and comments concise: detail belongs in rustdoc and tests.
- Don't use code comments to enforce invariance or patterns. Those should be manifested in the code design.

## Commands

MSRV is Rust 1.85.

```bash
mise run ci
cargo test --workspace --all-features
```

## Crates

- `crates/selo/`: Library.
