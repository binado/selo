use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, ErrorKind},
    marker::PhantomData,
    path::{Path, PathBuf},
};

use jiff::Timestamp;
use thiserror::Error;

use crate::{
    Algorithm, CheckError, CycleError, Digest, Entry, Lockfile, LockfileError, Meta, RelPath,
    Report, Values,
    check::{self, hash_if_file},
    graph::Graph,
    lockfile::write_atomic,
};

/// Outputs to record, with the sources, values and metadata they were made
/// from. Every output gets its own lockfile entry with the same sources,
/// values and metadata.
///
/// ```
/// use selo::{Algorithm, Record, RelPath};
///
/// let record = Record::new(())
///     .output(RelPath::new("out/table.csv")?)
///     .output(RelPath::new("out/plot.pdf")?)
///     .source(RelPath::new("data/raw.csv")?)
///     .value("script", Algorithm::Sha256.digest("python analyse.py"));
/// assert_eq!(record.outputs.len(), 2);
/// # Ok::<(), selo::PathError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Record<M> {
    /// Output files to record. They must exist when recording.
    pub outputs: Vec<RelPath>,
    /// Source files the outputs were made from. They must exist when
    /// recording.
    pub sources: Vec<RelPath>,
    /// Digests of named non-file inputs.
    pub values: Values,
    /// Caller-defined metadata.
    pub meta: M,
    /// Refuse to replace an entry whose recorded sources are not all among
    /// [`sources`](Self::sources), with [`RecordError::DropsSources`].
    /// Off by default: an entry is replaced whole. Set it with
    /// [`protect_sources`](Self::protect_sources).
    pub protect_sources: bool,
}

impl<M> Record<M> {
    /// An empty record with the given metadata.
    #[must_use]
    pub fn new(meta: M) -> Self {
        Self {
            outputs: Vec::new(),
            sources: Vec::new(),
            values: Values::new(),
            meta,
            protect_sources: false,
        }
    }

    /// Add an output file.
    #[must_use]
    pub fn output(mut self, path: RelPath) -> Self {
        self.outputs.push(path);
        self
    }

    /// Add a source file.
    #[must_use]
    pub fn source(mut self, path: RelPath) -> Self {
        self.sources.push(path);
        self
    }

    /// Add or replace a named value digest.
    #[must_use]
    pub fn value(mut self, name: impl Into<String>, digest: Digest) -> Self {
        self.values.insert(name.into(), digest);
        self
    }

    /// Refuse to drop sources that an output was recorded with. The check
    /// runs on the lockfile that [`Store::record`] loads and then writes, so
    /// the caller needs no separate load. It does not lock the file against
    /// other processes.
    ///
    /// ```
    /// use std::fs;
    ///
    /// use selo::{Record, RecordError, RelPath, Store};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let dir = tempfile::tempdir()?;
    /// fs::write(dir.path().join("raw.csv"), "1,2")?;
    /// fs::write(dir.path().join("table.csv"), "3")?;
    /// let store: Store = Store::new(dir.path(), RelPath::new("selo.lock")?);
    /// store.record(
    ///     Record::new(())
    ///         .output(RelPath::new("table.csv")?)
    ///         .source(RelPath::new("raw.csv")?),
    /// )?;
    ///
    /// let error = store
    ///     .record(Record::new(()).output(RelPath::new("table.csv")?).protect_sources())
    ///     .unwrap_err();
    /// let RecordError::DropsSources { output, dropped } = error else {
    ///     panic!("{error}");
    /// };
    /// assert_eq!((output.as_str(), dropped), ("table.csv", vec![RelPath::new("raw.csv")?]));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn protect_sources(mut self) -> Self {
        self.protect_sources = true;
        self
    }
}

impl<M> Lockfile<M> {
    /// Check that `record` could be recorded into this lockfile, without
    /// reading any file: it has outputs, and its sources, with the entries
    /// it would replace, form no cycle. Outputs and sources need not exist
    /// yet, so a caller can refuse a recording before running the command
    /// that makes the outputs.
    ///
    /// The record's metadata is not used, so it may have any type, such as
    /// `()` when the real metadata is only known after the command runs.
    /// [`Store::validate`] also refuses a record that tracks the store's
    /// lockfile; [`Store::record`] runs both checks again before writing.
    ///
    /// ```
    /// use selo::{Lockfile, Record, RecordError, RelPath};
    ///
    /// let lockfile: Lockfile<()> = Lockfile::default();
    /// let record = Record::new(())
    ///     .output(RelPath::new("a.csv")?)
    ///     .source(RelPath::new("a.csv")?);
    /// let Err(RecordError::Cycle(cycle)) = lockfile.check_record(&record) else {
    ///     panic!("expected a cycle");
    /// };
    /// assert_eq!(cycle.to_string(), "output 'a.csv' lists itself as a source");
    /// # Ok::<(), selo::PathError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::NoOutputs`], [`RecordError::Cycle`], or, for a
    /// record with [`protect_sources`](Record::protect_sources),
    /// [`RecordError::DropsSources`].
    pub fn check_record<N>(&self, record: &Record<N>) -> Result<(), RecordError> {
        let outputs: BTreeSet<&RelPath> = record.outputs.iter().collect();
        if outputs.is_empty() {
            return Err(RecordError::NoOutputs);
        }
        let sources: BTreeSet<&RelPath> = record.sources.iter().collect();
        let kept = self
            .entries()
            .iter()
            .filter(|(output, _)| !outputs.contains(output))
            .map(|(output, entry)| (output, entry.sources.keys().collect::<Vec<_>>()));
        let added = outputs
            .iter()
            .map(|output| (*output, sources.iter().copied().collect::<Vec<_>>()));
        Graph::build(kept.chain(added))?;

        if record.protect_sources {
            for output in outputs {
                let Some(entry) = self.get(output.as_str()) else {
                    continue;
                };
                let dropped: Vec<RelPath> = entry
                    .sources
                    .keys()
                    .filter(|source| !sources.contains(source))
                    .cloned()
                    .collect();
                if !dropped.is_empty() {
                    return Err(RecordError::DropsSources {
                        output: output.clone(),
                        dropped,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Recording failed. The lockfile is unchanged.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RecordError {
    /// The record has no outputs.
    #[error("a record needs at least one output")]
    NoOutputs,
    /// The record lists the lockfile as an output or a source.
    #[error("cannot record the lockfile '{0}' as an output or source")]
    TracksLockfile(RelPath),
    /// An output or source is not a regular file.
    #[error("'{0}' does not exist or is not a regular file")]
    NotAFile(RelPath),
    /// An output or source could not be read.
    #[error("could not read '{path}'")]
    Io {
        /// The file's path.
        path: RelPath,
        /// The I/O error.
        #[source]
        source: io::Error,
    },
    /// The record would make the dependencies cyclic.
    #[error(transparent)]
    Cycle(#[from] CycleError),
    /// The record has [`protect_sources`](Record::protect_sources) set and
    /// would replace an entry whose recorded sources it does not list.
    #[error(
        "recording '{output}' would drop {count} of its recorded sources",
        count = .dropped.len()
    )]
    DropsSources {
        /// The output whose entry would be replaced.
        output: RelPath,
        /// Its recorded sources that the record does not list, in path
        /// order.
        dropped: Vec<RelPath>,
    },
    /// The lockfile could not be read or written.
    #[error(transparent)]
    Lockfile(#[from] LockfileError),
}

/// Removing entries failed. The lockfile is unchanged.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RemoveError {
    /// The path has no entry in the lockfile.
    #[error("'{0}' is not recorded")]
    NotRecorded(RelPath),
    /// The lockfile could not be read or written.
    #[error(transparent)]
    Lockfile(#[from] LockfileError),
}

/// A provenance lockfile for files under a root directory.
///
/// `M` is the caller's per-entry metadata; use `()` for none.
///
/// ```
/// use std::fs;
///
/// use selo::{Record, RelPath, Status, Store};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let dir = tempfile::tempdir()?;
/// fs::write(dir.path().join("input.csv"), "1,2,3")?;
/// fs::write(dir.path().join("output.csv"), "6")?;
///
/// let store: Store = Store::new(dir.path(), RelPath::new("selo.lock")?);
/// store.record(
///     Record::new(())
///         .output(RelPath::new("output.csv")?)
///         .source(RelPath::new("input.csv")?),
/// )?;
/// assert!(store.check(|_| None)?.unwrap().is_fresh());
///
/// fs::write(dir.path().join("input.csv"), "1,2,3,4")?;
/// let report = store.check(|_| None)?.unwrap();
/// assert_eq!(report.get("output.csv").unwrap().status, Status::Stale);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Store<M = ()> {
    root: PathBuf,
    lockfile: RelPath,
    header: Option<String>,
    meta: PhantomData<fn() -> M>,
}

impl<M: Meta> Store<M> {
    /// A store for files under `root`, with its lockfile at `lockfile`
    /// relative to `root`. Nothing is read until a method needs it.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, lockfile: RelPath) -> Self {
        Self {
            root: root.into(),
            lockfile,
            header: None,
            meta: PhantomData,
        }
    }

    /// Write `comment` as `#` comment lines above the lockfile contents.
    #[must_use]
    pub fn with_header(mut self, comment: impl Into<String>) -> Self {
        self.header = Some(comment.into());
        self
    }

    /// The root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The lockfile path relative to the root.
    #[must_use]
    pub fn lockfile(&self) -> &RelPath {
        &self.lockfile
    }

    fn lockfile_path(&self) -> PathBuf {
        self.lockfile.to_path(&self.root)
    }

    /// Read and validate the lockfile. Returns `None` if it does not exist.
    ///
    /// # Errors
    ///
    /// Returns a [`LockfileError`] if the file cannot be read, is not a
    /// selo lockfile of the supported version
    /// ([`LockfileError::Format`]), does not match the format, tracks
    /// itself, or has cyclic dependencies.
    pub fn load(&self) -> Result<Option<Lockfile<M>>, LockfileError> {
        let path = self.lockfile_path();
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(LockfileError::Read { path, source }),
        };
        Lockfile::parse(&raw, &path, &self.lockfile).map(Some)
    }

    /// The lockfile contents that [`save`](Self::save) would write: the
    /// header, then the entries in path order.
    ///
    /// # Errors
    ///
    /// Returns a [`LockfileError`] if `lockfile` tracks this store's
    /// lockfile or an entry's metadata does not serialize as a table.
    pub fn render(&self, lockfile: &Lockfile<M>) -> Result<String, LockfileError> {
        lockfile.check_not_tracking(&self.lockfile_path(), &self.lockfile)?;
        lockfile.to_toml(self.header.as_deref())
    }

    /// Write `lockfile`, replacing the lockfile on disk. The write goes to a
    /// temporary file that is then renamed over the lockfile, so readers see
    /// the old or the new contents and a failed save changes nothing.
    ///
    /// Together with [`Lockfile::from_entries`], this imports entries
    /// whose digests and times were recorded elsewhere:
    ///
    /// ```
    /// use std::collections::BTreeMap;
    ///
    /// use selo::{Algorithm, Entry, Lockfile, RelPath, Status, Store};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let dir = tempfile::tempdir()?;
    /// std::fs::write(dir.path().join("sum.txt"), "6")?;
    ///
    /// let entry = Entry::new(
    ///     Algorithm::Sha256.digest("6"),
    ///     "2026-12-09T14:30:00Z".parse()?,
    ///     (),
    /// );
    /// let lockfile = Lockfile::from_entries(BTreeMap::from([(RelPath::new("sum.txt")?, entry)]))?;
    /// let store: Store = Store::new(dir.path(), RelPath::new("selo.lock")?);
    /// store.save(&lockfile)?;
    /// assert_eq!(store.load()?, Some(lockfile));
    /// assert!(store.check(|_| None)?.unwrap().is_fresh());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a [`LockfileError`] if [`render`](Self::render) fails or the
    /// file cannot be written.
    pub fn save(&self, lockfile: &Lockfile<M>) -> Result<(), LockfileError> {
        let contents = self.render(lockfile)?;
        let path = self.lockfile_path();
        write_atomic(&path, contents.as_bytes())
            .map_err(|source| LockfileError::Write { path, source })
    }

    /// Hash the record's outputs and sources and write one entry per output,
    /// replacing earlier entries for the same outputs. Repeated outputs and
    /// sources count once.
    ///
    /// Everything is validated and hashed before the lockfile is written,
    /// and the write is atomic, so a failed record leaves the lockfile as it
    /// was.
    ///
    /// # Errors
    ///
    /// Returns a [`RecordError`] if the record has no outputs, tracks the
    /// lockfile, names a file that is missing or unreadable, would create a
    /// dependency cycle or [drop protected sources](Record::protect_sources),
    /// or the lockfile cannot be read or written.
    pub fn record(&self, record: Record<M>) -> Result<(), RecordError> {
        self.check_tracking(&record)?;
        let mut lockfile = self.load()?.unwrap_or_default();
        lockfile.check_record(&record)?;

        let outputs: BTreeSet<RelPath> = record.outputs.into_iter().collect();
        let sources: BTreeSet<RelPath> = record.sources.into_iter().collect();
        let source_digests = sources
            .into_iter()
            .map(|source| self.hash(&source).map(|digest| (source, digest)))
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let generated_at = now();
        for output in outputs {
            let digest = self.hash(&output)?;
            lockfile.entries_mut().insert(
                output,
                Entry {
                    digest,
                    generated_at,
                    sources: source_digests.clone(),
                    values: record.values.clone(),
                    meta: record.meta.clone(),
                },
            );
        }
        self.save(&lockfile)?;
        Ok(())
    }

    /// Check `record` against the lockfile on disk as [`record`](Self::record)
    /// would, without reading its outputs or sources, which need not exist
    /// yet. Use it to refuse a recording before running the command that
    /// makes the outputs. As with [`Lockfile::check_record`], the record's
    /// metadata may have any type.
    ///
    /// ```
    /// use std::fs;
    ///
    /// use selo::{Record, RecordError, RelPath, Store};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let dir = tempfile::tempdir()?;
    /// fs::write(dir.path().join("raw.csv"), "1,2")?;
    /// fs::write(dir.path().join("table.csv"), "3")?;
    /// let store: Store = Store::new(dir.path(), RelPath::new("selo.lock")?);
    /// store.record(
    ///     Record::new(())
    ///         .output(RelPath::new("table.csv")?)
    ///         .source(RelPath::new("raw.csv")?),
    /// )?;
    ///
    /// // `raw.csv` from `table.csv` would close a cycle.
    /// let next = Record::new(())
    ///     .output(RelPath::new("raw.csv")?)
    ///     .source(RelPath::new("table.csv")?);
    /// assert!(matches!(store.validate(&next), Err(RecordError::Cycle(_))));
    ///
    /// // A plot that does not exist yet is fine.
    /// let plot = Record::new(())
    ///     .output(RelPath::new("plot.pdf")?)
    ///     .source(RelPath::new("table.csv")?);
    /// store.validate(&plot)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a [`RecordError`] if the record has no outputs, tracks the
    /// lockfile, would create a dependency cycle or
    /// [drop protected sources](Record::protect_sources), or if the lockfile
    /// cannot be read.
    pub fn validate<N>(&self, record: &Record<N>) -> Result<(), RecordError> {
        self.check_tracking(record)?;
        self.load()?.unwrap_or_default().check_record(record)
    }

    fn check_tracking<N>(&self, record: &Record<N>) -> Result<(), RecordError> {
        if record.outputs.is_empty() {
            return Err(RecordError::NoOutputs);
        }
        if record.outputs.contains(&self.lockfile) || record.sources.contains(&self.lockfile) {
            return Err(RecordError::TracksLockfile(self.lockfile.clone()));
        }
        Ok(())
    }

    fn hash(&self, path: &RelPath) -> Result<Digest, RecordError> {
        hash_if_file(&path.to_path(&self.root), Algorithm::default())
            .map_err(|source| RecordError::Io {
                path: path.clone(),
                source,
            })?
            .ok_or_else(|| RecordError::NotAFile(path.clone()))
    }

    /// Check every recorded output against the files on disk and the
    /// caller's current values, in dependency order. Returns `None` if the
    /// lockfile does not exist.
    ///
    /// `current_values` is called once per output with its path and returns
    /// the current digests of that output's named values. Any name whose
    /// digest differs, or that is present on only one side, gives a
    /// [`Reason::ValueChanged`](crate::Reason::ValueChanged). Returning
    /// `None` skips the value comparison for that output, so `|_| None`
    /// checks files only.
    ///
    /// # Errors
    ///
    /// Returns a [`CheckError`] if the lockfile is invalid or a recorded file
    /// exists but cannot be read.
    pub fn check(
        &self,
        current_values: impl FnMut(&RelPath) -> Option<Values>,
    ) -> Result<Option<Report<M>>, CheckError> {
        let Some(lockfile) = self.load()? else {
            return Ok(None);
        };
        self.check_lockfile(lockfile, current_values).map(Some)
    }

    /// Like [`check`](Self::check), for a lockfile the caller has already
    /// loaded, for example to validate its entries first, so that it is not
    /// read and parsed twice. The entries move into the report's
    /// [`recorded`](crate::EntryReport::recorded) fields.
    ///
    /// ```
    /// use std::fs;
    ///
    /// use selo::{Record, RelPath, Store};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let dir = tempfile::tempdir()?;
    /// fs::write(dir.path().join("paper.pdf"), "pdf")?;
    /// let store: Store = Store::new(dir.path(), RelPath::new("selo.lock")?);
    /// store.record(Record::new(()).output(RelPath::new("paper.pdf")?))?;
    ///
    /// let lockfile = store.load()?.expect("just recorded");
    /// assert!(lockfile.entries().keys().all(|output| output.as_str().ends_with(".pdf")));
    /// assert!(store.check_lockfile(lockfile, |_| None)?.is_fresh());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a [`CheckError`] if `lockfile` tracks this store's lockfile
    /// or a recorded file exists but cannot be read.
    pub fn check_lockfile(
        &self,
        lockfile: Lockfile<M>,
        current_values: impl FnMut(&RelPath) -> Option<Values>,
    ) -> Result<Report<M>, CheckError> {
        let path = self.lockfile_path();
        lockfile.check_not_tracking(&path, &self.lockfile)?;
        let graph = lockfile
            .graph()
            .map_err(|source| LockfileError::Cycle { path, source })?;
        check::check(&self.root, lockfile, &graph, current_values)
    }

    /// Remove the entries for `paths` and, if `prune` is set, every entry
    /// whose output is no longer a regular file. Returns the removed output
    /// paths: `paths` in the order given, then pruned ones in path order.
    ///
    /// The lockfile is written only if something was removed. Without a
    /// lockfile, pruning alone removes nothing.
    ///
    /// # Errors
    ///
    /// Returns a [`RemoveError`] if a path is not recorded or the lockfile
    /// cannot be read or written.
    pub fn remove(&self, paths: &[RelPath], prune: bool) -> Result<Vec<RelPath>, RemoveError> {
        let Some(mut lockfile) = self.load()? else {
            return match paths.first() {
                Some(path) => Err(RemoveError::NotRecorded(path.clone())),
                None => Ok(Vec::new()),
            };
        };
        let mut removed = Vec::new();
        for path in paths {
            if removed.contains(path) {
                continue;
            }
            if lockfile.entries_mut().remove(path).is_none() {
                return Err(RemoveError::NotRecorded(path.clone()));
            }
            removed.push(path.clone());
        }
        if prune {
            lockfile.entries_mut().retain(|output, _| {
                let exists = output.to_path(&self.root).is_file();
                if !exists {
                    removed.push(output.clone());
                }
                exists
            });
        }
        if !removed.is_empty() {
            self.save(&lockfile)?;
        }
        Ok(removed)
    }
}

/// The current time truncated to whole seconds, so lockfiles stay short.
fn now() -> Timestamp {
    let now = Timestamp::now();
    Timestamp::from_second(now.as_second()).unwrap_or(now)
}
