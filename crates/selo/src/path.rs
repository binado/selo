use std::{
    borrow::Borrow,
    fmt,
    path::{Component, Path, PathBuf},
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

/// A normalized path relative to a [`Store`](crate::Store)'s root.
///
/// It is non-empty, uses `/` separators, and has no `.`, `..` or empty
/// segments, no backslashes, no control characters and no Windows drive
/// prefix such as `C:`, so each file has exactly one spelling in a lockfile
/// on every platform.
///
/// ```
/// use std::path::Path;
///
/// use selo::RelPath;
///
/// assert_eq!(RelPath::new("figures/plot.pdf")?.as_str(), "figures/plot.pdf");
/// assert!(RelPath::new("../escape.pdf").is_err());
/// assert!(RelPath::new("/etc/passwd").is_err());
/// assert!(RelPath::new("C:/windows").is_err());
/// assert!(RelPath::new("a//b").is_err());
///
/// // Converting from a `Path` normalizes the separators that `Path` ignores.
/// let path = RelPath::try_from(Path::new("./figures//plot.pdf"))?;
/// assert_eq!(path.as_str(), "figures/plot.pdf");
/// # Ok::<(), selo::PathError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(String);

impl RelPath {
    /// Validate a path that is already in normal form.
    ///
    /// # Errors
    ///
    /// Returns a [`PathError`] if the path is empty, absolute, escapes the
    /// root, or is not in normal form.
    pub fn new(path: impl Into<String>) -> Result<Self, PathError> {
        let path = path.into();
        if path.is_empty() {
            return Err(PathError::Empty);
        }
        if path.starts_with('/') || has_drive_prefix(&path) {
            return Err(PathError::Absolute(path));
        }
        if path.split('/').any(|segment| segment == "..") {
            return Err(PathError::Escapes(path));
        }
        let normal = path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != ".")
            && !path.contains('\\')
            && !path.chars().any(char::is_control);
        if !normal {
            return Err(PathError::NotNormal(path));
        }
        Ok(Self(path))
    }

    /// The path as a string with `/` separators.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Join this path onto `root`.
    #[must_use]
    pub fn to_path(&self, root: &Path) -> PathBuf {
        root.join(&self.0)
    }

    /// The path as an owned string with `/` separators.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }

    /// Whether `prefix` is this path or one of its ancestors. Paths are
    /// compared by whole segments, so `paper/a.pdf` starts with `paper` but
    /// `paper2/a.pdf` does not.
    ///
    /// ```
    /// use selo::RelPath;
    ///
    /// let path = RelPath::new("paper/figures/a.pdf")?;
    /// assert!(path.starts_with(&RelPath::new("paper")?));
    /// assert!(path.starts_with(&path));
    /// assert!(!path.starts_with(&RelPath::new("pap")?));
    /// # Ok::<(), selo::PathError>(())
    /// ```
    #[must_use]
    pub fn starts_with(&self, prefix: &RelPath) -> bool {
        self.rest_after(prefix).is_some()
    }

    /// The rest of this path below the ancestor `prefix`. Returns `None` if
    /// `prefix` is not an ancestor, if it is the path itself (the rest would
    /// be empty), or if the rest would begin with a Windows drive prefix
    /// such as `C:`.
    ///
    /// ```
    /// use selo::RelPath;
    ///
    /// let path = RelPath::new("paper/figures/a.pdf")?;
    /// let local = path.strip_prefix(&RelPath::new("paper")?).unwrap();
    /// assert_eq!(local.as_str(), "figures/a.pdf");
    /// assert_eq!(path.strip_prefix(&path), None);
    /// # Ok::<(), selo::PathError>(())
    /// ```
    #[must_use]
    pub fn strip_prefix(&self, prefix: &RelPath) -> Option<RelPath> {
        match self.rest_after(prefix)? {
            "" => None,
            rest => Self::new(rest).ok(),
        }
    }

    fn rest_after(&self, prefix: &RelPath) -> Option<&str> {
        match self.0.strip_prefix(prefix.as_str())? {
            "" => Some(""),
            rest => rest.strip_prefix('/'),
        }
    }

    /// This path followed by `path`. Both are valid, so the result is too.
    ///
    /// ```
    /// use selo::RelPath;
    ///
    /// let lockfile = RelPath::new("paper")?.join(&RelPath::new("texv.lock")?);
    /// assert_eq!(lockfile.as_str(), "paper/texv.lock");
    /// # Ok::<(), selo::PathError>(())
    /// ```
    #[must_use]
    pub fn join(&self, path: &RelPath) -> RelPath {
        Self(format!("{}/{}", self.0, path.0))
    }

    /// The path without its last segment, or `None` for a single segment.
    ///
    /// ```
    /// use selo::RelPath;
    ///
    /// let path = RelPath::new("paper/figures/a.pdf")?;
    /// assert_eq!(path.parent(), Some(RelPath::new("paper/figures")?));
    /// assert_eq!(RelPath::new("a.pdf")?.parent(), None);
    /// # Ok::<(), selo::PathError>(())
    /// ```
    #[must_use]
    pub fn parent(&self) -> Option<RelPath> {
        self.0
            .rsplit_once('/')
            .map(|(parent, _)| Self(parent.to_owned()))
    }

    /// The last segment.
    ///
    /// ```
    /// use selo::RelPath;
    ///
    /// assert_eq!(RelPath::new("paper/figures/a.pdf")?.file_name(), "a.pdf");
    /// assert_eq!(RelPath::new("a.pdf")?.file_name(), "a.pdf");
    /// # Ok::<(), selo::PathError>(())
    /// ```
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }
}

impl From<RelPath> for String {
    fn from(path: RelPath) -> Self {
        path.0
    }
}

/// Whether the path starts with a Windows drive letter and colon, such as
/// `C:` in `C:/x` or `C:x`.
fn has_drive_prefix(path: &str) -> bool {
    matches!(path.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic())
}

impl TryFrom<&Path> for RelPath {
    type Error = PathError;

    /// Convert a relative filesystem path, dropping `.` components and
    /// repeated separators.
    fn try_from(path: &Path) -> Result<Self, PathError> {
        let lossy = || path.to_string_lossy().into_owned();
        let mut parts = Vec::new();
        for component in path.components() {
            match component {
                Component::Normal(part) => {
                    parts.push(part.to_str().ok_or_else(|| PathError::NotUtf8(lossy()))?);
                }
                Component::CurDir => {}
                Component::ParentDir => return Err(PathError::Escapes(lossy())),
                Component::RootDir | Component::Prefix(_) => {
                    return Err(PathError::Absolute(lossy()));
                }
            }
        }
        Self::new(parts.join("/"))
    }
}

impl TryFrom<&str> for RelPath {
    type Error = PathError;

    fn try_from(path: &str) -> Result<Self, PathError> {
        Self::new(path)
    }
}

impl TryFrom<String> for RelPath {
    type Error = PathError;

    fn try_from(path: String) -> Result<Self, PathError> {
        Self::new(path)
    }
}

impl FromStr for RelPath {
    type Err = PathError;

    fn from_str(path: &str) -> Result<Self, PathError> {
        Self::new(path)
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for RelPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for RelPath {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl Serialize for RelPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RelPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

/// A path cannot be a [`RelPath`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PathError {
    /// The path is empty.
    #[error("path must not be empty")]
    Empty,
    /// The path is absolute or starts with a Windows drive prefix.
    #[error("path '{0}' must be relative")]
    Absolute(String),
    /// The path has a `..` component.
    #[error("path '{0}' must not contain '..'")]
    Escapes(String),
    /// The path has `.` or empty segments, backslashes or control characters.
    #[error(
        "path '{0}' must use single '/' separators without '.' segments, backslashes or control characters"
    )]
    NotNormal(String),
    /// The path is not valid UTF-8.
    #[error("path '{0}' must be valid UTF-8")]
    NotUtf8(String),
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{PathError, RelPath};

    #[test]
    fn rejects_non_normal_strings() {
        for bad in ["a/./b", "a//b", "a/", "./a", "a\\b", "a\nb"] {
            assert!(
                matches!(RelPath::new(bad), Err(PathError::NotNormal(_))),
                "{bad:?}"
            );
        }
        assert_eq!(RelPath::new(""), Err(PathError::Empty));
        assert!(matches!(RelPath::new("a/../b"), Err(PathError::Escapes(_))));
        assert!(matches!(RelPath::new("/a"), Err(PathError::Absolute(_))));
    }

    #[test]
    fn rejects_windows_prefixes_on_every_platform() {
        for bad in ["C:/x", "C:x", "c:/x", "C:"] {
            assert!(
                matches!(RelPath::new(bad), Err(PathError::Absolute(_))),
                "{bad:?}"
            );
        }
        for bad in ["\\\\server\\share\\x", "\\x", "a\\b"] {
            assert!(
                matches!(RelPath::new(bad), Err(PathError::NotNormal(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn allows_colons_that_are_not_a_drive_prefix() {
        for good in ["a/b:c", "ab:c", "1:x", "a/C:x", "file:name.txt"] {
            assert_eq!(RelPath::new(good).unwrap().as_str(), good);
        }
    }

    fn assert_valid(path: &RelPath) {
        assert_eq!(RelPath::new(path.as_str()).as_ref(), Ok(path));
    }

    #[test]
    fn helpers_compare_whole_segments_and_keep_paths_valid() {
        let path = RelPath::new("paper/figures/a.pdf").unwrap();
        let paper = RelPath::new("paper").unwrap();
        for prefix in ["paper", "paper/figures", "paper/figures/a.pdf"] {
            assert!(path.starts_with(&RelPath::new(prefix).unwrap()), "{prefix}");
        }
        for other in ["pap", "paper/fig", "paper/figures/a.pdf/b", "figures"] {
            let other = RelPath::new(other).unwrap();
            assert!(!path.starts_with(&other), "{other}");
            assert_eq!(path.strip_prefix(&other), None, "{other}");
        }

        let local = path.strip_prefix(&paper).unwrap();
        assert_eq!(local.as_str(), "figures/a.pdf");
        assert_valid(&local);
        assert_eq!(paper.join(&local), path);
        assert_valid(&paper.join(&local));
        assert_eq!(path.strip_prefix(&path), None);

        // The rest would look like a Windows drive, which no `RelPath` may.
        let drive = RelPath::new("a/C:x").unwrap();
        assert!(drive.starts_with(&RelPath::new("a").unwrap()));
        assert_eq!(drive.strip_prefix(&RelPath::new("a").unwrap()), None);

        let parents: Vec<String> = std::iter::successors(Some(path.clone()), RelPath::parent)
            .inspect(assert_valid)
            .map(String::from)
            .collect();
        assert_eq!(parents, ["paper/figures/a.pdf", "paper/figures", "paper"]);
        assert_eq!(path.file_name(), "a.pdf");
        assert_eq!(paper.file_name(), "paper");
        assert_eq!(path.clone().into_string(), "paper/figures/a.pdf");
    }

    #[test]
    fn converts_filesystem_paths() {
        assert_eq!(
            RelPath::try_from(Path::new("a/./b/")).unwrap().as_str(),
            "a/b"
        );
        assert!(matches!(
            RelPath::try_from(Path::new("/a")),
            Err(PathError::Absolute(_))
        ));
        assert!(matches!(
            RelPath::try_from(Path::new("a/../b")),
            Err(PathError::Escapes(_))
        ));
        assert_eq!(RelPath::try_from(Path::new(".")), Err(PathError::Empty));
    }
}
