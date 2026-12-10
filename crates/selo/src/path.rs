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
