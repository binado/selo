//! Content-hashed provenance lockfiles for generated files.
//!
//! A [`Store`] records which output files were made from which source
//! files and named values, with a SHA-256 [`Digest`] of each, in a TOML
//! lockfile. [`Store::check`] then classifies every output as
//! [`Status::Fresh`], [`Stale`](Status::Stale), [`Drifted`](Status::Drifted),
//! [`Tainted`](Status::Tainted) or [`Missing`](Status::Missing), following
//! outputs that are sources of other outputs, and gives a rebuild order.
//!
//! selo does not run commands and knows nothing about version control.
//! Callers attach their own per-entry metadata through the [`Meta`] trait.
//!
//! ```
//! use std::fs;
//!
//! use selo::{Algorithm, Meta, Record, RelPath, Status, Store, Values};
//! use serde::{Deserialize, Serialize};
//!
//! #[derive(Clone, Serialize, Deserialize)]
//! struct Job {
//!     command: String,
//!     dirty: bool,
//! }
//!
//! impl Meta for Job {
//!     fn tainted(&self) -> bool {
//!         self.dirty
//!     }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let dir = tempfile::tempdir()?;
//! fs::write(dir.path().join("data.csv"), "1,2,3")?;
//! fs::write(dir.path().join("sum.txt"), "6")?;
//!
//! let script = "python sum.py data.csv > sum.txt";
//! let store = Store::new(dir.path(), RelPath::new("provenance.lock")?);
//! store.record(
//!     Record::new(Job { command: script.into(), dirty: false })
//!         .output(RelPath::new("sum.txt")?)
//!         .source(RelPath::new("data.csv")?)
//!         .value("script", Algorithm::Sha256.digest(script)),
//! )?;
//!
//! let edited = Values::from([(
//!     "script".to_owned(),
//!     Algorithm::Sha256.digest("python sum.py --fast data.csv > sum.txt"),
//! )]);
//! let report = store.check(|_| Some(edited.clone()))?.expect("lockfile exists");
//! assert_eq!(report.get("sum.txt").unwrap().status, Status::Stale);
//! assert_eq!(report.rebuild_order, [RelPath::new("sum.txt")?]);
//! # Ok(())
//! # }
//! ```

mod check;
mod digest;
mod graph;
mod lockfile;
mod path;
mod store;

pub use check::{CheckError, Counts, EntryReport, Reason, Report, Status};
pub use digest::{Algorithm, Digest, Hasher, ParseDigestError};
pub use graph::CycleError;
/// The timestamp type of [`Entry::generated_at`], re-exported from `jiff`.
pub use jiff::Timestamp;
pub use lockfile::{Entry, FORMAT_VERSION, FormatProblem, Lockfile, LockfileError, Values};
pub use path::{PathError, RelPath};
pub use store::{Record, RecordError, RemoveError, Store};

use serde::{Serialize, de::DeserializeOwned};

/// Per-entry metadata owned by the caller.
///
/// selo stores it as the entry's `meta` table and never interprets it,
/// except through [`tainted`](Self::tainted). It must serialize as a
/// table, as a unit or as `None`; the last two, and an empty table, write
/// no `meta` table. Use `()` for no metadata.
///
/// ```
/// use selo::Meta;
/// use serde::{Deserialize, Serialize};
///
/// #[derive(Clone, Serialize, Deserialize)]
/// struct Build {
///     revision: String,
///     dirty: bool,
/// }
///
/// impl Meta for Build {
///     fn tainted(&self) -> bool {
///         self.dirty
///     }
/// }
/// ```
pub trait Meta: Serialize + DeserializeOwned + Clone {
    /// Whether the output was produced under conditions that make it
    /// untrustworthy even though its files match, such as a build from
    /// uncommitted changes. A tainted entry that is otherwise fresh is
    /// [`Status::Tainted`], and so is every output made from it.
    fn tainted(&self) -> bool {
        false
    }
}

impl Meta for () {}

/// Optional metadata: `None` writes no `meta` table and is never tainted.
impl<M: Meta> Meta for Option<M> {
    fn tainted(&self) -> bool {
        self.as_ref().is_some_and(Meta::tainted)
    }
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

/// Callers must not match these enums exhaustively, so that variants can be
/// added in a minor release:
///
/// ```compile_fail,E0004
/// fn name(status: selo::Status) -> &'static str {
///     match status {
///         selo::Status::Fresh => "fresh",
///         selo::Status::Tainted => "tainted",
///         selo::Status::Stale => "stale",
///         selo::Status::Drifted => "drifted",
///         selo::Status::Missing => "missing",
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// fn path(reason: &selo::Reason) -> Option<&selo::RelPath> {
///     match reason {
///         selo::Reason::SourceModified { path }
///         | selo::Reason::SourceMissing { path }
///         | selo::Reason::UpstreamStale { path }
///         | selo::Reason::UpstreamDrifted { path }
///         | selo::Reason::UpstreamTainted { path } => Some(path),
///         selo::Reason::ValueChanged { .. } => None,
///     }
/// }
/// ```
///
/// Nor build these structs with a literal, so that fields can be added:
///
/// ```compile_fail,E0639
/// let record = selo::Record {
///     outputs: Vec::new(),
///     sources: Vec::new(),
///     values: selo::Values::new(),
///     meta: (),
/// };
/// ```
///
/// ```compile_fail,E0639
/// let entry = selo::Entry {
///     digest: selo::Algorithm::Sha256.digest("x"),
///     generated_at: selo::Timestamp::UNIX_EPOCH,
///     sources: Default::default(),
///     values: selo::Values::new(),
///     meta: (),
/// };
/// ```
#[cfg(doctest)]
struct NonExhaustiveDoctests;
