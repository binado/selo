# selo

Content-hashed provenance lockfiles with dependency tracking for generated files.

The library lives in [`crates/selo`](crates/selo). Its
[README](crates/selo/README.md) covers usage, the lockfile format and the
non-goals.

[Read the guide](https://binado.github.io/selo/) · [Rust API reference](https://docs.rs/selo/)

## Setup

Install [Rust](https://rustup.rs/) 1.85 or newer and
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

To build the guide, run `mise run book`. The output is in `target/book`.
For a live preview, run `mise run serve`.

## License

MIT. See [LICENSE](LICENSE).
