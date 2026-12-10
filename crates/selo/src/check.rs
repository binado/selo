use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    fs::{self, File},
    io::{self, ErrorKind},
    path::Path,
};

use dagr::Node;
use serde::Serialize;
use thiserror::Error;

use crate::{Algorithm, Digest, Entry, LockfileError, Meta, RelPath, Values, graph::Graph};

/// The state of a recorded output.
///
/// When several apply, the greatest wins. The order is precedence, from
/// least to most severe: `Fresh < Tainted < Stale < Drifted < Missing`, so
/// the [`max`](Iterator::max) of several statuses is the one to report.
///
/// ```
/// use selo::Status;
///
/// let worst = [Status::Tainted, Status::Missing, Status::Stale].into_iter().max();
/// assert_eq!(worst, Some(Status::Missing));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Status {
    /// The output and all its inputs match the lockfile.
    Fresh,
    /// The output is otherwise fresh, but its metadata or an upstream
    /// output's metadata is [tainted](Meta::tainted).
    Tainted,
    /// A source or value changed, or an upstream output is stale or drifted.
    Stale,
    /// The output file no longer matches its recorded digest.
    Drifted,
    /// The output file does not exist.
    Missing,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Tainted => "tainted",
            Self::Stale => "stale",
            Self::Drifted => "drifted",
            Self::Missing => "missing",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why an output is not fresh, beyond its own file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Reason {
    /// A source file's digest differs from the recorded one.
    SourceModified {
        /// The source path.
        path: RelPath,
    },
    /// A source file no longer exists.
    SourceMissing {
        /// The source path.
        path: RelPath,
    },
    /// A source is itself a recorded output, and it is stale.
    UpstreamStale {
        /// The source path.
        path: RelPath,
    },
    /// A source is itself a recorded output, and it drifted.
    UpstreamDrifted {
        /// The source path.
        path: RelPath,
    },
    /// A source is itself a recorded output, and it is tainted.
    UpstreamTainted {
        /// The source path.
        path: RelPath,
    },
    /// A named value was added, removed or changed.
    ValueChanged {
        /// The value's name.
        name: String,
    },
}

impl Reason {
    /// Whether this reason makes the output [`Status::Stale`]. Only
    /// [`Reason::UpstreamTainted`] does not; it makes the output
    /// [`Status::Tainted`] instead.
    #[must_use]
    pub fn invalidates(&self) -> bool {
        !matches!(self, Self::UpstreamTainted { .. })
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceModified { path } => write!(f, "source '{path}' was modified"),
            Self::SourceMissing { path } => write!(f, "source '{path}' is missing"),
            Self::UpstreamStale { path } => write!(f, "upstream output '{path}' is stale"),
            Self::UpstreamDrifted { path } => write!(f, "upstream output '{path}' drifted"),
            Self::UpstreamTainted { path } => write!(f, "upstream output '{path}' is tainted"),
            Self::ValueChanged { name } => write!(f, "value '{name}' changed"),
        }
    }
}

/// The result of checking one recorded output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct EntryReport<M> {
    /// The output path.
    pub path: RelPath,
    /// The output's status.
    pub status: Status,
    /// What changed upstream of the output: sources in path order, then
    /// values in name order.
    pub reasons: Vec<Reason>,
    /// What the lockfile recorded for the output.
    pub recorded: Entry<M>,
}

/// How many outputs have each [`Status`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Counts {
    /// All outputs.
    pub total: usize,
    /// Fresh outputs.
    pub fresh: usize,
    /// Stale outputs.
    pub stale: usize,
    /// Drifted outputs.
    pub drifted: usize,
    /// Tainted outputs.
    pub tainted: usize,
    /// Missing outputs.
    pub missing: usize,
}

impl Counts {
    /// The number of outputs with `status`.
    #[must_use]
    pub fn get(&self, status: Status) -> usize {
        match status {
            Status::Fresh => self.fresh,
            Status::Stale => self.stale,
            Status::Drifted => self.drifted,
            Status::Tainted => self.tainted,
            Status::Missing => self.missing,
        }
    }

    fn add(&mut self, status: Status) {
        self.total += 1;
        *match status {
            Status::Fresh => &mut self.fresh,
            Status::Stale => &mut self.stale,
            Status::Drifted => &mut self.drifted,
            Status::Tainted => &mut self.tainted,
            Status::Missing => &mut self.missing,
        } += 1;
    }
}

/// The result of [`Store::check`](crate::Store::check).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Report<M> {
    /// One report per recorded output, in path order.
    pub entries: Vec<EntryReport<M>>,
    /// How many outputs have each status.
    pub counts: Counts,
    /// The outputs that are not fresh, sources before the outputs made from
    /// them.
    pub rebuild_order: Vec<RelPath>,
    /// Whether some output in `rebuild_order` is a source of another one.
    pub rebuild_dependencies: bool,
}

impl<M> Report<M> {
    /// Whether every output is fresh.
    #[must_use]
    pub fn is_fresh(&self) -> bool {
        self.counts.fresh == self.counts.total
    }

    /// The report for an output path.
    #[must_use]
    pub fn get(&self, output: &str) -> Option<&EntryReport<M>> {
        self.entries
            .binary_search_by(|entry| entry.path.as_str().cmp(output))
            .ok()
            .map(|index| &self.entries[index])
    }
}

/// Checking a lockfile failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CheckError {
    /// The lockfile could not be loaded.
    #[error(transparent)]
    Lockfile(#[from] LockfileError),
    /// A recorded file exists but could not be read.
    #[error("could not read '{path}'")]
    Io {
        /// The file's path.
        path: RelPath,
        /// The I/O error.
        #[source]
        source: io::Error,
    },
}

/// Digests of files on disk, computed at most once per node and algorithm.
struct Disk<'a> {
    root: &'a Path,
    digests: HashMap<(Node, Algorithm), Option<Digest>>,
}

impl Disk<'_> {
    fn digest(
        &mut self,
        node: Node,
        path: &RelPath,
        algorithm: Algorithm,
    ) -> Result<Option<Digest>, CheckError> {
        if let Some(digest) = self.digests.get(&(node, algorithm)) {
            return Ok(*digest);
        }
        let digest =
            hash_if_file(&path.to_path(self.root), algorithm).map_err(|source| CheckError::Io {
                path: path.clone(),
                source,
            })?;
        self.digests.insert((node, algorithm), digest);
        Ok(digest)
    }
}

/// Hash a regular file, or return `None` if there is no regular file.
pub(crate) fn hash_if_file(path: &Path, algorithm: Algorithm) -> io::Result<Option<Digest>> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => algorithm.digest_reader(File::open(path)?).map(Some),
        Ok(_) => Ok(None),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Compare recorded values against the caller's. `None` skips the
/// comparison.
fn value_reasons(recorded: &Values, current: Option<&Values>) -> Vec<Reason> {
    let Some(current) = current else {
        return Vec::new();
    };
    let names: BTreeSet<&String> = recorded.keys().chain(current.keys()).collect();
    names
        .into_iter()
        .filter(|name| recorded.get(*name) != current.get(*name))
        .map(|name| Reason::ValueChanged { name: name.clone() })
        .collect()
}

pub(crate) fn check<M: Meta>(
    root: &Path,
    lockfile: crate::Lockfile<M>,
    graph: &Graph,
    mut current_values: impl FnMut(&RelPath) -> Option<Values>,
) -> Result<Report<M>, CheckError> {
    let mut disk = Disk {
        root,
        digests: HashMap::new(),
    };
    let mut entries = lockfile.into_entries();
    let mut statuses: Vec<Option<Status>> = vec![None; graph.dag.len()];
    let mut evaluated = Vec::with_capacity(entries.len());

    for node in graph.dag.topological() {
        let path = graph.path(node);
        let Some(entry) = entries.remove(path) else {
            continue;
        };
        let mut reasons = Vec::new();
        for (source, recorded) in &entry.sources {
            let source_node = graph.node(source);
            let reason = match disk.digest(source_node, source, recorded.algorithm())? {
                None => Some(Reason::SourceMissing {
                    path: source.clone(),
                }),
                Some(current) if current != *recorded => Some(Reason::SourceModified {
                    path: source.clone(),
                }),
                Some(_) => match statuses.get(source_node.index()).copied().flatten() {
                    Some(Status::Stale) => Some(Reason::UpstreamStale {
                        path: source.clone(),
                    }),
                    Some(Status::Drifted) => Some(Reason::UpstreamDrifted {
                        path: source.clone(),
                    }),
                    Some(Status::Tainted) => Some(Reason::UpstreamTainted {
                        path: source.clone(),
                    }),
                    Some(Status::Fresh | Status::Missing) | None => None,
                },
            };
            reasons.extend(reason);
        }
        reasons.extend(value_reasons(&entry.values, current_values(path).as_ref()));

        let status = match disk.digest(node, path, entry.digest.algorithm())? {
            None => Status::Missing,
            Some(current) if current != entry.digest => Status::Drifted,
            Some(_) if reasons.iter().any(Reason::invalidates) => Status::Stale,
            Some(_)
                if entry.meta.tainted()
                    || reasons
                        .iter()
                        .any(|reason| matches!(reason, Reason::UpstreamTainted { .. })) =>
            {
                Status::Tainted
            }
            Some(_) => Status::Fresh,
        };
        statuses[node.index()] = Some(status);
        evaluated.push(EntryReport {
            path: path.clone(),
            status,
            reasons,
            recorded: entry,
        });
    }
    evaluated.sort_by(|a, b| a.path.cmp(&b.path));

    let not_fresh = graph
        .dag
        .nodes()
        .filter(|node| statuses[node.index()].is_some_and(|status| status != Status::Fresh));
    let (affected, old) = graph.dag.subgraph(not_fresh);
    let rebuild_order = affected
        .topological()
        .map(|node| graph.path(old[node.index()]).clone())
        .collect();

    let mut counts = Counts::default();
    for entry in &evaluated {
        counts.add(entry.status);
    }
    Ok(Report {
        entries: evaluated,
        counts,
        rebuild_order,
        rebuild_dependencies: affected.edge_count() > 0,
    })
}
