use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
};

use jiff::Timestamp;
use serde::{
    Deserialize, Serialize, Serializer,
    de::{
        DeserializeOwned,
        value::{self, MapDeserializer, UnitDeserializer},
    },
    ser::Impossible,
};
use thiserror::Error;
use toml_edit::{DocumentMut, Item, Table};

use crate::{CycleError, Digest, Meta, RelPath, graph::Graph};

/// The lockfile format version this crate reads and writes.
pub const FORMAT_VERSION: u32 = 1;

/// Named digests of non-file inputs, such as script text or parameters.
pub type Values = BTreeMap<String, Digest>;

/// A validated lockfile: entries keyed by output path whose sources form no
/// cycle.
///
/// [`Store::load`](crate::Store::load) reads one, and
/// [`from_entries`](Self::from_entries) builds one, for example to import
/// records from another format. [`Store::save`](crate::Store::save) writes
/// it in path order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lockfile<M> {
    entries: BTreeMap<RelPath, Entry<M>>,
}

/// An empty lockfile.
impl<M> Default for Lockfile<M> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

/// What was recorded for one output file.
///
/// Build one with [`Entry::new`], then set its sources and values.
///
/// ```
/// use selo::{Algorithm, Entry, RelPath, Timestamp};
///
/// let mut entry = Entry::new(
///     Algorithm::Sha256.digest("plot"),
///     "2026-12-09T14:30:00Z".parse::<Timestamp>()?,
///     (),
/// );
/// entry
///     .sources
///     .insert(RelPath::new("data.csv")?, Algorithm::Sha256.digest("1,2,3"));
/// assert!(entry.values.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Entry<M> {
    /// The output file's digest when it was recorded.
    pub digest: Digest,
    /// When the output was recorded, in whole seconds.
    pub generated_at: Timestamp,
    /// Source files and their digests when the output was recorded.
    pub sources: BTreeMap<RelPath, Digest>,
    /// Digests of named non-file inputs supplied by the caller.
    pub values: Values,
    /// Caller-defined metadata, stored as the entry's `meta` table.
    pub meta: M,
}

impl<M> Entry<M> {
    /// An entry for an output with `digest`, recorded at `generated_at`,
    /// without sources or values.
    #[must_use]
    pub fn new(digest: Digest, generated_at: Timestamp, meta: M) -> Self {
        Self {
            digest,
            generated_at,
            sources: BTreeMap::new(),
            values: Values::new(),
            meta,
        }
    }
}

impl<M> Lockfile<M> {
    /// A lockfile with `entries`, keyed by output path.
    ///
    /// ```
    /// use std::collections::BTreeMap;
    ///
    /// use selo::{Algorithm, Entry, Lockfile, RelPath, Timestamp};
    ///
    /// let at: Timestamp = "2026-12-09T14:30:00Z".parse()?;
    /// let digest = |text: &str| Algorithm::Sha256.digest(text);
    /// let mut table = Entry::new(digest("table"), at, ());
    /// table.sources.insert(RelPath::new("plot.pdf")?, digest("plot"));
    /// let mut plot = Entry::new(digest("plot"), at, ());
    /// plot.sources.insert(RelPath::new("table.csv")?, digest("table"));
    ///
    /// let entries = BTreeMap::from([
    ///     (RelPath::new("table.csv")?, table),
    ///     (RelPath::new("plot.pdf")?, plot),
    /// ]);
    /// let cycle = Lockfile::from_entries(entries).unwrap_err();
    /// assert_eq!(cycle.cycle().len(), 3);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a [`CycleError`] if the entries' sources form a cycle.
    pub fn from_entries(entries: BTreeMap<RelPath, Entry<M>>) -> Result<Self, CycleError> {
        let lockfile = Self { entries };
        lockfile.graph()?;
        Ok(lockfile)
    }

    /// The entries keyed by output path, in path order.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<RelPath, Entry<M>> {
        &self.entries
    }

    /// The entry recorded for an output path.
    #[must_use]
    pub fn get(&self, output: &str) -> Option<&Entry<M>> {
        self.entries.get(output)
    }

    /// The number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the lockfile has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn entries_mut(&mut self) -> &mut BTreeMap<RelPath, Entry<M>> {
        &mut self.entries
    }

    /// The entries keyed by output path. Pass them, changed, to
    /// [`from_entries`](Self::from_entries) to build another lockfile.
    #[must_use]
    pub fn into_entries(self) -> BTreeMap<RelPath, Entry<M>> {
        self.entries
    }

    pub(crate) fn graph(&self) -> Result<Graph, CycleError> {
        Graph::build(
            self.entries
                .iter()
                .map(|(output, entry)| (output, entry.sources.keys())),
        )
    }
}

/// A lockfile could not be read, validated or written.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LockfileError {
    /// The file could not be read.
    #[error("could not read lockfile '{}'", .path.display())]
    Read {
        /// The lockfile path.
        path: PathBuf,
        /// The I/O error.
        #[source]
        source: io::Error,
    },
    /// The file could not be written.
    #[error("could not write lockfile '{}'", .path.display())]
    Write {
        /// The lockfile path.
        path: PathBuf,
        /// The I/O error.
        #[source]
        source: io::Error,
    },
    /// The file is a selo lockfile of the supported version, but it is not
    /// valid TOML or its entries do not match the format, including invalid
    /// paths and digests.
    #[error("invalid lockfile '{}'", .path.display())]
    Parse {
        /// The lockfile path.
        path: PathBuf,
        /// The parser's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The file is TOML, but not a selo lockfile of format version
    /// [`FORMAT_VERSION`]: another tool's file, an older layout, or a newer
    /// selo format. Callers can offer a migration instead of reporting
    /// corruption.
    #[error(
        "'{}' is not a selo lockfile of format version {FORMAT_VERSION}",
        .path.display()
    )]
    Format {
        /// The lockfile path.
        path: PathBuf,
        /// What does not match.
        #[source]
        problem: FormatProblem,
    },
    /// The lockfile lists itself as an output or a source.
    #[error("lockfile '{}' must not track itself", .path.display())]
    TracksItself {
        /// The lockfile path.
        path: PathBuf,
    },
    /// The entries' sources form a cycle.
    #[error("invalid lockfile '{}'", .path.display())]
    Cycle {
        /// The lockfile path.
        path: PathBuf,
        /// The cycle.
        #[source]
        source: CycleError,
    },
    /// An entry has no `meta` table and the metadata type cannot be built
    /// without one.
    #[error("entry '{entry}' in lockfile '{}' has no meta table", .path.display())]
    MissingMeta {
        /// The lockfile path.
        path: PathBuf,
        /// The output path of the entry.
        entry: RelPath,
        /// Why the metadata type rejected an absent table.
        #[source]
        source: value::Error,
    },
    /// An entry's metadata could not be written as a TOML table.
    #[error("could not write the meta table of entry '{entry}'")]
    SerializeMeta {
        /// The output path of the entry.
        entry: RelPath,
        /// The serializer's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// Why a file is not a selo lockfile of the supported version.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum FormatProblem {
    /// There is no integer `version` key.
    #[error("missing integer 'version'")]
    MissingVersion,
    /// The format version is not [`FORMAT_VERSION`].
    #[error("unsupported format version {0}")]
    UnsupportedVersion(i64),
    /// A top-level key other than `version` and `outputs`, such as the
    /// `artifact` array of another tool's lockfile.
    #[error("unknown top-level key '{0}'")]
    UnknownKey(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound = "M: DeserializeOwned")]
struct RawLockfile<M> {
    #[serde(rename = "version")]
    _version: i64,
    #[serde(default = "BTreeMap::new")]
    outputs: BTreeMap<RelPath, RawEntry<M>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound = "M: DeserializeOwned")]
struct RawEntry<M> {
    digest: Digest,
    generated_at: Timestamp,
    #[serde(default)]
    sources: BTreeMap<RelPath, Digest>,
    #[serde(default)]
    values: Values,
    #[serde(default = "Option::default")]
    meta: Option<M>,
}

/// Build metadata for an entry without a `meta` table: first from an empty
/// table, then from a unit, so that both structs of optional fields and
/// `()` or `Option<T>` work.
fn absent_meta<M: DeserializeOwned>() -> Result<M, value::Error> {
    let empty = MapDeserializer::<_, value::Error>::new(std::iter::empty::<(String, String)>());
    M::deserialize(empty).or_else(|_| M::deserialize(UnitDeserializer::<value::Error>::new()))
}

impl<M: Meta> Lockfile<M> {
    pub(crate) fn parse(raw: &str, path: &Path, lockfile: &RelPath) -> Result<Self, LockfileError> {
        let parse_error = |source: Box<dyn std::error::Error + Send + Sync>| LockfileError::Parse {
            path: path.to_owned(),
            source,
        };
        let document: DocumentMut = raw.parse().map_err(|error| parse_error(Box::new(error)))?;
        check_format(&document).map_err(|problem| LockfileError::Format {
            path: path.to_owned(),
            problem,
        })?;
        let raw: RawLockfile<M> =
            toml_edit::de::from_document(document).map_err(|error| parse_error(Box::new(error)))?;
        let mut entries = BTreeMap::new();
        for (output, entry) in raw.outputs {
            let meta = match entry.meta {
                Some(meta) => meta,
                None => absent_meta().map_err(|source| LockfileError::MissingMeta {
                    path: path.to_owned(),
                    entry: output.clone(),
                    source,
                })?,
            };
            entries.insert(
                output,
                Entry {
                    digest: entry.digest,
                    generated_at: entry.generated_at,
                    sources: entry.sources,
                    values: entry.values,
                    meta,
                },
            );
        }
        let parsed = Self::from_entries(entries).map_err(|source| LockfileError::Cycle {
            path: path.to_owned(),
            source,
        })?;
        parsed.check_not_tracking(path, lockfile)?;
        Ok(parsed)
    }

    /// Refuse a lockfile that lists `lockfile`, its own path, as an output or
    /// a source.
    pub(crate) fn check_not_tracking(
        &self,
        path: &Path,
        lockfile: &RelPath,
    ) -> Result<(), LockfileError> {
        let tracks_itself = self.entries.contains_key(lockfile)
            || self
                .entries
                .values()
                .any(|entry| entry.sources.contains_key(lockfile));
        if tracks_itself {
            return Err(LockfileError::TracksItself {
                path: path.to_owned(),
            });
        }
        Ok(())
    }

    pub(crate) fn to_toml(&self, header: Option<&str>) -> Result<String, LockfileError> {
        let mut document = DocumentMut::new();
        document.insert("version", toml_edit::value(i64::from(FORMAT_VERSION)));
        let mut outputs = Table::new();
        outputs.set_implicit(true);
        for (output, entry) in &self.entries {
            let mut table = Table::new();
            table.insert("digest", toml_edit::value(entry.digest.to_string()));
            table.insert(
                "generated_at",
                toml_edit::value(entry.generated_at.to_string()),
            );
            if !entry.sources.is_empty() {
                table.insert("sources", Item::Table(digest_table(&entry.sources)));
            }
            if !entry.values.is_empty() {
                table.insert("values", Item::Table(digest_table(&entry.values)));
            }
            if let Some(meta) = meta_table(output, &entry.meta)? {
                table.insert("meta", Item::Table(meta));
            }
            outputs.insert(output.as_str(), Item::Table(table));
        }
        if !outputs.is_empty() {
            document.insert("outputs", Item::Table(outputs));
        }
        let mut contents = String::new();
        if let Some(header) = header {
            for line in header.lines() {
                if line.is_empty() {
                    contents.push_str("#\n");
                } else {
                    contents.push_str("# ");
                    contents.push_str(line);
                    contents.push('\n');
                }
            }
        }
        contents.push_str(&document.to_string());
        Ok(contents)
    }
}

/// Check the top-level shape: the version first, so that a newer format
/// with new keys reports its version.
fn check_format(document: &DocumentMut) -> Result<(), FormatProblem> {
    let version = document
        .get("version")
        .and_then(Item::as_integer)
        .ok_or(FormatProblem::MissingVersion)?;
    if version != i64::from(FORMAT_VERSION) {
        return Err(FormatProblem::UnsupportedVersion(version));
    }
    match document
        .iter()
        .find(|(key, _)| !matches!(*key, "version" | "outputs"))
    {
        Some((key, _)) => Err(FormatProblem::UnknownKey(key.to_owned())),
        None => Ok(()),
    }
}

fn digest_table<K: AsRef<str>>(digests: &BTreeMap<K, Digest>) -> Table {
    let mut table = Table::new();
    for (key, digest) in digests {
        table.insert(key.as_ref(), toml_edit::value(digest.to_string()));
    }
    table
}

/// Serialize metadata as a table. A unit, `None` or an empty table writes
/// no `meta` table at all.
fn meta_table<M: Serialize>(output: &RelPath, meta: &M) -> Result<Option<Table>, LockfileError> {
    let serialize_error =
        |source: Box<dyn std::error::Error + Send + Sync>| LockfileError::SerializeMeta {
            entry: output.clone(),
            source,
        };
    match meta.serialize(toml_edit::ser::ValueSerializer::new()) {
        Ok(toml_edit::Value::InlineTable(table)) if table.is_empty() => Ok(None),
        Ok(toml_edit::Value::InlineTable(table)) => Ok(Some(table.into_table())),
        Ok(_) => Err(serialize_error(
            "metadata must serialize as a table, a unit or None".into(),
        )),
        Err(_) if meta.serialize(AbsentProbe).is_ok() => Ok(None),
        Err(error) => Err(serialize_error(Box::new(error))),
    }
}

/// Succeeds only for a value that is itself a unit or `None`, so that a unit
/// nested inside a table is not mistaken for absent metadata.
struct AbsentProbe;

#[derive(Debug, Error)]
#[error("not a unit or None")]
struct NotAbsent;

impl serde::ser::Error for NotAbsent {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self
    }
}

macro_rules! present {
    ($($method:ident($($arg:ty),*) -> $ret:ty;)*) => {
        $(fn $method(self, $(_: $arg),*) -> Result<$ret, NotAbsent> {
            Err(NotAbsent)
        })*
    };
}

impl Serializer for AbsentProbe {
    type Ok = ();
    type Error = NotAbsent;
    type SerializeSeq = Impossible<(), NotAbsent>;
    type SerializeTuple = Impossible<(), NotAbsent>;
    type SerializeTupleStruct = Impossible<(), NotAbsent>;
    type SerializeTupleVariant = Impossible<(), NotAbsent>;
    type SerializeMap = Impossible<(), NotAbsent>;
    type SerializeStruct = Impossible<(), NotAbsent>;
    type SerializeStructVariant = Impossible<(), NotAbsent>;

    fn serialize_none(self) -> Result<(), NotAbsent> {
        Ok(())
    }

    fn serialize_unit(self) -> Result<(), NotAbsent> {
        Ok(())
    }

    fn serialize_unit_struct(self, _: &'static str) -> Result<(), NotAbsent> {
        Ok(())
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), NotAbsent> {
        value.serialize(self)
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), NotAbsent> {
        value.serialize(self)
    }

    present! {
        serialize_bool(bool) -> ();
        serialize_i8(i8) -> ();
        serialize_i16(i16) -> ();
        serialize_i32(i32) -> ();
        serialize_i64(i64) -> ();
        serialize_u8(u8) -> ();
        serialize_u16(u16) -> ();
        serialize_u32(u32) -> ();
        serialize_u64(u64) -> ();
        serialize_f32(f32) -> ();
        serialize_f64(f64) -> ();
        serialize_char(char) -> ();
        serialize_str(&str) -> ();
        serialize_bytes(&[u8]) -> ();
        serialize_unit_variant(&'static str, u32, &'static str) -> ();
        serialize_seq(Option<usize>) -> Self::SerializeSeq;
        serialize_tuple(usize) -> Self::SerializeTuple;
        serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct;
        serialize_tuple_variant(&'static str, u32, &'static str, usize) -> Self::SerializeTupleVariant;
        serialize_map(Option<usize>) -> Self::SerializeMap;
        serialize_struct(&'static str, usize) -> Self::SerializeStruct;
        serialize_struct_variant(&'static str, u32, &'static str, usize) -> Self::SerializeStructVariant;
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), NotAbsent> {
        Err(NotAbsent)
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Write `contents` to a temporary file next to `path`, then rename it over
/// `path`, so readers see either the old or the new file. The temporary file
/// is removed on failure. An existing file's permissions are kept.
pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .map_or_else(|| "selo".into(), |name| name.to_string_lossy().into_owned());
    let temp = parent.join(format!(
        ".{name}.{}.{}.tmp",
        process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        if let Ok(existing) = fs::metadata(path) {
            file.set_permissions(existing.permissions())?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::write_atomic;

    #[test]
    fn failed_atomic_write_removes_its_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("selo.lock");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("occupant"), b"x").unwrap();

        assert!(write_atomic(&target, b"version = 1\n").is_err());
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["selo.lock"]);
    }

    #[test]
    fn atomic_write_replaces_and_keeps_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("selo.lock");
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

        write_atomic(&target, b"new").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
