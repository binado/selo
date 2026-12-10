# selo

Content-hashed provenance lockfiles with dependency tracking for generated files.

selo records which output files were made from which source files and named
values, with a digest of each, in a TOML lockfile. Checking the lockfile tells
you which outputs are out of date, why, and in what order to rebuild them. An
output can be a source of another output, so staleness propagates downstream.

Each output gets one of five statuses. When several apply, the first wins:

| Status    | Meaning                                                               |
|-----------|-----------------------------------------------------------------------|
| `missing` | The output file does not exist.                                       |
| `drifted` | The output file no longer matches its recorded digest.                |
| `stale`   | A source or value changed, or an upstream output is stale or drifted. |
| `tainted` | Otherwise fresh, but its metadata or an upstream output's is tainted. |
| `fresh`   | The output and everything it was made from match the lockfile.        |

`Status` implements `Ord` in this precedence, with `missing` the greatest, so
the maximum of several statuses is the one that applies.

## Example

```rust,no_run
use std::path::Path;

use selo::{Algorithm, Meta, Record, RelPath, Status, Store, Values};
use serde::{Deserialize, Serialize};

/// Your own per-entry metadata. Use `()` for none.
#[derive(Clone, Serialize, Deserialize)]
struct Job {
    command: String,
    dirty: bool,
}

impl Meta for Job {
    fn tainted(&self) -> bool {
        self.dirty
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::new(Path::new("paper"), RelPath::new("provenance.lock")?)
        .with_header("Managed by my-tool; do not edit by hand.");

    let script = "python plot.py data/raw.csv";
    // Run the script yourself, then record what it produced.
    store.record(
        Record::new(Job { command: script.into(), dirty: false })
            .output(RelPath::new("figures/plot.pdf")?)
            .source(RelPath::new("data/raw.csv")?)
            .value("script", Algorithm::Sha256.digest(script)),
    )?;

    // Later, pass the current value digests of each output, or `|_| None`
    // to compare files only.
    let current = Values::from([("script".to_owned(), Algorithm::Sha256.digest(script))]);
    if let Some(report) = store.check(|_| Some(current.clone()))? {
        for entry in &report.entries {
            if entry.status != Status::Fresh {
                println!("{}: {}", entry.path, entry.status);
                for reason in &entry.reasons {
                    println!("  {reason}");
                }
            }
        }
        println!("rebuild order: {:?}", report.rebuild_order);
    }
    Ok(())
}
```

All paths are relative to the store's root, use `/` separators, and may not be
absolute, start with a Windows drive such as `C:`, or contain `..`.
`RelPath` enforces this on every platform, and its helpers (`join`,
`strip_prefix`, `starts_with`, `parent`, `file_name`) only return valid paths.

## API overview

| Item                                  | Purpose                                                                    |
|---------------------------------------|----------------------------------------------------------------------------|
| `Store::record(Record)`               | Hash the record's files and replace the outputs' entries.                  |
| `Store::validate(&Record)`            | Run `record`'s checks without reading the record's files.                  |
| `Record::protect_sources()`           | Refuse to drop sources an output was recorded with.                        |
| `Store::check(values)`                | Load the lockfile and classify every output.                               |
| `Store::check_lockfile(lockfile, ..)` | Classify the outputs of a lockfile that is already loaded.                 |
| `Store::remove(paths, prune)`         | Remove entries, and optionally those whose output is gone.                 |
| `Store::load()`                       | Read and validate the lockfile.                                            |
| `Lockfile::from_entries(map)`         | Build a lockfile from entries, such as ones imported from another format.  |
| `Lockfile::check_record(&Record)`     | Check a record for cycles against a loaded lockfile, without any I/O.      |
| `Store::save(&lockfile)`              | Write a lockfile atomically; `Store::render` returns the same text.        |

Building or loading a `Lockfile` refuses cyclic sources, so every lockfile
that `save` writes is acyclic.

## Lockfile format

Format version 1. Entries are keyed by output path and written in path order,
as are sources and values, so the file is deterministic and diffs well. Writes
go to a temporary file in the same directory, which is then renamed over the
lockfile. Loading rejects unknown keys, invalid paths or digests, a lockfile
that tracks itself, and dependency cycles. A file without an integer
`version`, with another version, or with top-level keys other than `version`
and `outputs` is reported as `LockfileError::Format` rather than as
corruption, so a tool can offer to migrate its older lockfiles.

```toml
# Managed by my-tool; do not edit by hand.
version = 1

[outputs."data/summary.csv"]
digest = "sha256:5d41402abc4b2a76b9719d911017c592ae2f45ab0bf8d1bbd55f4cb4f8e9a3b7"
generated_at = "2026-12-09T14:30:00Z"

[outputs."data/summary.csv".sources]
"scripts/sim.py" = "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"

[outputs."figures/plot.pdf"]
digest = "sha256:fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9"
generated_at = "2026-12-09T14:31:02Z"

[outputs."figures/plot.pdf".sources]
"data/summary.csv" = "sha256:5d41402abc4b2a76b9719d911017c592ae2f45ab0bf8d1bbd55f4cb4f8e9a3b7"

[outputs."figures/plot.pdf".values]
script = "sha256:baa5a0964d3320fbc0c6a922140453c8513ea24ab8fd0577034804a967248096"

[outputs."figures/plot.pdf".meta]
command = "python plot.py data/summary.csv"
dirty = false
```

| Key                | Contents                                                       |
|--------------------|----------------------------------------------------------------|
| `version`          | The format version, `1`.                                       |
| `outputs."<path>"` | One table per output file.                                     |
| `.digest`          | The output's digest when recorded.                             |
| `.generated_at`    | The recording time, RFC 3339 UTC, whole seconds.               |
| `.sources`         | Source path to digest. Omitted when empty.                     |
| `.values`          | Value name to digest, for non-file inputs. Omitted when empty. |
| `.meta`            | The caller's metadata, opaque to selo. Omitted when empty.     |

Digests are self-describing, `<algorithm>:<hex>`. Version 1 writes only
`sha256`; other algorithms can be added without a format change. The caller
owns the `meta` schema, including any version field of its own.

## Non-goals

- No version control: selo never calls Git. Record a revision or a dirty flag
  in your metadata and report it through `Meta::tainted`.
- No execution: selo never runs commands. Run them yourself, then record.
- No stat cache yet: every check hashes every recorded file.

MSRV is Rust 1.85. Licensed under MIT. See the
[repository](https://github.com/binado/selo) for the workspace.
