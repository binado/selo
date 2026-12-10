use std::{
    fmt,
    io::{self, Read},
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::Digest as _;
use thiserror::Error;

/// The size of the read buffer used to hash files and readers.
const BUFFER_LEN: usize = 64 * 1024;

/// A hash algorithm that a [`Digest`] can name.
///
/// The lockfile writer uses [`Algorithm::default`], which is SHA-256.
/// The enum is non-exhaustive so that more algorithms can be added behind
/// cargo features without changing the lockfile format: every digest
/// carries its algorithm's name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// SHA-256, written as `sha256:<64 hex digits>`.
    #[default]
    Sha256,
}

impl Algorithm {
    const ALL: [Self; 1] = [Self::Sha256];

    /// The name used as the digest prefix, such as `sha256`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
        }
    }

    /// The digest length in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
        }
    }

    /// Hash a byte string, such as a script's text or a parameter value.
    ///
    /// ```
    /// use selo::Algorithm;
    ///
    /// let digest = Algorithm::Sha256.digest(b"abc");
    /// assert_eq!(
    ///     digest.to_string(),
    ///     "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    /// );
    /// ```
    #[must_use]
    pub fn digest(self, bytes: impl AsRef<[u8]>) -> Digest {
        let mut hasher = Hasher::new(self);
        hasher.update(bytes.as_ref());
        hasher.finalize()
    }

    /// Hash everything a reader yields.
    ///
    /// # Errors
    ///
    /// Returns the reader's I/O error.
    pub fn digest_reader(self, mut reader: impl Read) -> io::Result<Digest> {
        let mut hasher = Hasher::new(self);
        let mut buffer = vec![0_u8; BUFFER_LEN];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => return Ok(hasher.finalize()),
                Ok(count) => hasher.update(&buffer[..count]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.name() == name)
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// An incremental hasher for one [`Algorithm`].
///
/// ```
/// use selo::{Algorithm, Hasher};
///
/// let mut hasher = Hasher::new(Algorithm::Sha256);
/// hasher.update(b"a");
/// hasher.update(b"bc");
/// assert_eq!(hasher.finalize(), Algorithm::Sha256.digest(b"abc"));
/// ```
#[derive(Clone, Debug)]
pub struct Hasher(State);

#[derive(Clone, Debug)]
enum State {
    Sha256(sha2::Sha256),
}

impl Hasher {
    /// Start hashing with `algorithm`.
    #[must_use]
    pub fn new(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Sha256 => Self(State::Sha256(sha2::Sha256::new())),
        }
    }

    /// Feed bytes to the hasher.
    pub fn update(&mut self, bytes: &[u8]) {
        match &mut self.0 {
            State::Sha256(state) => state.update(bytes),
        }
    }

    /// Finish hashing and return the digest.
    #[must_use]
    pub fn finalize(self) -> Digest {
        match self.0 {
            State::Sha256(state) => Digest {
                algorithm: Algorithm::Sha256,
                bytes: state.finalize().into(),
            },
        }
    }
}

impl io::Write for Hasher {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A self-describing content digest, written as `<algorithm>:<lowercase hex>`.
///
/// ```
/// use selo::{Algorithm, Digest};
///
/// let digest: Digest =
///     "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".parse()?;
/// assert_eq!(digest.algorithm(), Algorithm::Sha256);
/// assert_eq!(digest, Algorithm::Sha256.digest(b"abc"));
/// assert!("md5:900150983cd24fb0d6963f7d28e17f72".parse::<Digest>().is_err());
/// # Ok::<(), selo::ParseDigestError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest {
    algorithm: Algorithm,
    bytes: [u8; 32],
}

impl Digest {
    /// The algorithm that produced this digest.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The raw digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.algorithm.output_len()]
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.algorithm)?;
        for byte in self.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({self})")
    }
}

/// A string is not a valid [`Digest`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ParseDigestError {
    /// The string has no `<algorithm>:` prefix.
    #[error("digest '{0}' must look like '<algorithm>:<hex>'")]
    MissingAlgorithm(String),
    /// The prefix names an algorithm this build does not know.
    #[error("unknown digest algorithm '{0}'")]
    UnknownAlgorithm(String),
    /// The hex part has the wrong length or is not lowercase hex.
    #[error("{algorithm} digest must have {} lowercase hex digits", .algorithm.output_len() * 2)]
    InvalidHex {
        /// The algorithm named by the prefix.
        algorithm: Algorithm,
    },
}

impl FromStr for Digest {
    type Err = ParseDigestError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (name, hex) = value
            .split_once(':')
            .ok_or_else(|| ParseDigestError::MissingAlgorithm(value.to_owned()))?;
        let algorithm = Algorithm::from_name(name)
            .ok_or_else(|| ParseDigestError::UnknownAlgorithm(name.to_owned()))?;
        let invalid = || ParseDigestError::InvalidHex { algorithm };
        let len = algorithm.output_len();
        if hex.len() != len * 2 {
            return Err(invalid());
        }
        let mut bytes = [0_u8; 32];
        for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            let (high, low) = (pair[0], pair[1]);
            *byte = (nibble(high).ok_or_else(invalid)? << 4) | nibble(low).ok_or_else(invalid)?;
        }
        Ok(Self { algorithm, bytes })
    }
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{Algorithm, Digest, ParseDigestError};

    #[test]
    fn display_round_trips() {
        let digest = Algorithm::Sha256.digest(b"selo");
        let text = digest.to_string();
        assert!(text.starts_with("sha256:"));
        assert_eq!(text.len(), "sha256:".len() + 64);
        assert_eq!(text.parse::<Digest>().unwrap(), digest);
    }

    #[test]
    fn rejects_malformed_digests() {
        let zeros = "0".repeat(64);
        assert!(matches!(
            zeros.parse::<Digest>(),
            Err(ParseDigestError::MissingAlgorithm(_))
        ));
        assert!(matches!(
            format!("blake3:{zeros}").parse::<Digest>(),
            Err(ParseDigestError::UnknownAlgorithm(name)) if name == "blake3"
        ));
        for bad in [
            "sha256:",
            "sha256:abc",
            &format!("sha256:{}", "A".repeat(64)),
        ] {
            assert!(
                matches!(
                    bad.parse::<Digest>(),
                    Err(ParseDigestError::InvalidHex { .. })
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn reader_matches_bytes() {
        let data = vec![7_u8; 200_000];
        assert_eq!(
            Algorithm::Sha256.digest_reader(data.as_slice()).unwrap(),
            Algorithm::Sha256.digest(&data)
        );
    }
}
