//! Captured output as evidence files.
//!
//! What a compiler or a program under test writes is chosen by code this
//! tool does not control, so it is never stored inside `report.json`. Each
//! stream is a file of raw bytes in the report's evidence directory, and the
//! report records only its size, its digest and whether the capture was cut
//! ([`StreamRecord`]). A stream that captured nothing has no file.
//!
//! Streams are addressed by [`StreamRef`]. Its path is built from fixed words,
//! a profile name and an identifier that passed validation, never from text a
//! caller or a program supplied.
use crate::{Result, config::identifier, digest, instrument::Profile};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum StreamName {
    Stdout,
    Stderr,
    /// Reports the sanitizer runtime wrote to its private log directory.
    SanitizerLog,
}

impl StreamName {
    pub const ALL: [StreamName; 3] = [Self::Stdout, Self::Stderr, Self::SanitizerLog];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::SanitizerLog => "sanitizer_log",
        }
    }
}

impl std::str::FromStr for StreamName {
    type Err = String;

    fn from_str(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == name)
            .ok_or_else(|| "stream name must be stdout, stderr or sanitizer_log".into())
    }
}

/// The process a stream came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamSource {
    /// The build of the target.
    Build,
    /// The build of the profile's control program.
    ControlBuild,
    /// One run of the control program, by its mode.
    Control(String),
    /// One case, by its ID.
    Case(String),
}

/// Names one captured stream of a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRef {
    pub profile: Profile,
    pub source: StreamSource,
    pub name: StreamName,
}

impl StreamRef {
    /// Where the stream is kept, relative to the evidence directory:
    ///
    /// ```text
    /// streams/<profile>/build.<name>
    /// streams/<profile>/control-build.<name>
    /// streams/<profile>/controls/<mode>.<name>
    /// streams/<profile>/cases/<case>.<name>
    /// ```
    pub fn path(&self) -> Result<PathBuf> {
        let root = Path::new("streams").join(self.profile.name());
        let name = self.name.as_str();
        let owned = |directory: &str, id: &str| {
            if identifier(id) {
                Ok(root.join(directory).join(format!("{id}.{name}")))
            } else {
                Err("a stream is named by a valid case ID or control mode".to_string())
            }
        };
        match &self.source {
            StreamSource::Build => Ok(root.join(format!("build.{name}"))),
            StreamSource::ControlBuild => Ok(root.join(format!("control-build.{name}"))),
            StreamSource::Control(mode) => owned("controls", mode),
            StreamSource::Case(id) => owned("cases", id),
        }
    }
}

/// What a report records about one captured stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamRecord {
    /// Captured bytes. A stream with none has no file.
    pub bytes: usize,
    /// SHA-256 of the captured bytes.
    pub sha256: String,
    /// The capture stopped at its limit; the process wrote, or could have
    /// written, more.
    pub truncated: bool,
}

impl StreamRecord {
    pub fn of(bytes: &[u8], truncated: bool) -> Self {
        Self {
            bytes: bytes.len(),
            sha256: digest(bytes),
            truncated,
        }
    }

    /// Whether a record of an empty stream carries the digest of nothing.
    pub fn consistent_when_empty(&self) -> bool {
        self.bytes != 0 || self.sha256 == digest(b"")
    }
}

/// The streams of one process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Streams {
    pub stdout: StreamRecord,
    pub stderr: StreamRecord,
    /// Present for processes that ran with a private sanitizer log directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitizer_log: Option<StreamRecord>,
}

impl Streams {
    pub fn get(&self, name: StreamName) -> Option<&StreamRecord> {
        match name {
            StreamName::Stdout => Some(&self.stdout),
            StreamName::Stderr => Some(&self.stderr),
            StreamName::SanitizerLog => self.sanitizer_log.as_ref(),
        }
    }

    /// Every recorded stream of a process, addressed for its report.
    pub fn list<'a>(
        &'a self,
        profile: Profile,
        source: &StreamSource,
    ) -> impl Iterator<Item = (StreamRef, &'a StreamRecord)> + use<'a> {
        let source = source.clone();
        StreamName::ALL.into_iter().filter_map(move |name| {
            let reference = StreamRef {
                profile,
                source: source.clone(),
                name,
            };
            self.get(name).map(|record| (reference, record))
        })
    }
}

/// A bounded part of a stream, as [`crate::report::Store::read_stream`] returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPage {
    /// The requested bytes, exactly as captured.
    pub bytes: Vec<u8>,
    /// The size of the whole captured stream.
    pub total_bytes: usize,
    /// The capture itself was cut at its limit; see [`StreamRecord::truncated`].
    pub truncated_capture: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(source: StreamSource, name: StreamName) -> StreamRef {
        StreamRef {
            profile: Profile::AsanUbsan,
            source,
            name,
        }
    }

    #[test]
    fn stream_paths_come_only_from_fixed_words_and_valid_identifiers() {
        let path = |source, name| reference(source, name).path().unwrap();
        assert_eq!(
            path(StreamSource::Build, StreamName::Stderr),
            Path::new("streams/asan-ubsan/build.stderr")
        );
        assert_eq!(
            path(StreamSource::ControlBuild, StreamName::Stdout),
            Path::new("streams/asan-ubsan/control-build.stdout")
        );
        assert_eq!(
            path(
                StreamSource::Control("clean".into()),
                StreamName::SanitizerLog
            ),
            Path::new("streams/asan-ubsan/controls/clean.sanitizer_log")
        );
        // A case may be named like a fixed word without meeting it.
        assert_eq!(
            path(StreamSource::Case("build".into()), StreamName::Stdout),
            Path::new("streams/asan-ubsan/cases/build.stdout")
        );
        for hostile in ["", "..", "../x", "a/b", ".hidden", "a b", "a\nb", "a\0"] {
            for source in [
                StreamSource::Case(hostile.into()),
                StreamSource::Control(hostile.into()),
            ] {
                assert!(
                    reference(source, StreamName::Stdout).path().is_err(),
                    "{hostile:?}"
                );
            }
        }
        assert!("stdout".parse::<StreamName>().is_ok());
        assert_eq!(
            "sanitizer_log".parse::<StreamName>(),
            Ok(StreamName::SanitizerLog)
        );
        assert!("stdin".parse::<StreamName>().is_err());
    }

    #[test]
    fn records_hold_size_digest_and_truncation_and_nothing_else() {
        let record = StreamRecord::of(b"abc", true);
        assert_eq!(
            serde_json::to_value(&record).unwrap(),
            serde_json::json!({
                "bytes": 3,
                "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "truncated": true
            })
        );
        assert!(StreamRecord::of(b"", false).consistent_when_empty());
        let mut forged = StreamRecord::of(b"", false);
        forged.sha256 = record.sha256.clone();
        assert!(!forged.consistent_when_empty());
        let streams = Streams {
            stdout: StreamRecord::of(b"", false),
            stderr: record,
            sanitizer_log: None,
        };
        let listed: Vec<_> = streams
            .list(Profile::AsanUbsan, &StreamSource::Case("one".into()))
            .map(|(reference, record)| (reference.name, record.bytes))
            .collect();
        assert_eq!(listed, [(StreamName::Stdout, 0), (StreamName::Stderr, 3)]);
        assert!(
            serde_json::from_value::<Streams>(serde_json::json!({
                "stdout": streams.stdout, "stderr": streams.stderr, "text": "x"
            }))
            .is_err()
        );
    }
}
