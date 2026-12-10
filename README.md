# selo

Content-hashed provenance lockfiles with dependency tracking for generated files.

The library lives in [`crates/selo`](crates/selo). Its
[README](crates/selo/README.md) covers usage, the lockfile format and the
non-goals.

## Setup

Install [Rust](https://rustup.rs/) 1.88 or newer and
[mise](https://mise.jdx.dev/). When this directory is not already inside a git
work tree, the template runs `git init -b main`. Commit the generated files,
then install prek and register the hooks:

```console
git add -A
git commit -m "Initial commit"
mise install
```

The hooks run `cargo fmt` and `cargo clippy`. Without mise, install
[prek](https://prek.j178.dev/) and run `prek install`.

## Development

```console
mise run ci
```

That checks formatting, denies clippy warnings, runs the tests, builds, and
builds the docs. The same checks without mise:

```console
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --all-features
```

## Update from the template

The template runs `cargo generate-lockfile`, so updates must explicitly trust it:

```console
copier update --trust
```

Pinned to the Copier release this template targets:

```console
uvx copier@9.19.1 update --trust
```

Review the changes, run `mise run ci`, and commit the template updates together
with the refreshed `Cargo.lock`.

## License

MIT. See [LICENSE](LICENSE).
