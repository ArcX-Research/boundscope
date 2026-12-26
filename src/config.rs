use crate::{
    Result,
    checks::{fuzz, prove},
    files::Directory,
    instrument::Profile,
    isolation::Policy,
    toolchain::KNOWN_TOOLS,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path, PathBuf},
};

pub const CONFIG_BYTES: usize = 1024 * 1024;
pub const FILE_BYTES: usize = 2 * 1024 * 1024;
pub const TOTAL_SOURCE_BYTES: usize = 16 * 1024 * 1024;
/// Decoded standard input of one case.
pub const INPUT_BYTES: usize = 1024 * 1024;
/// Decoded standard input of all cases of one target.
pub const TOTAL_INPUT_BYTES: usize = 16 * 1024 * 1024;
const INLINE_INPUT_BYTES: usize = 65_536;

pub const SCHEMA_V1: &str = "boundscope.targets.v1";
pub const SCHEMA_V2: &str = "boundscope.targets.v2";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema: String,
    pub compiler: PathBuf,
    /// Optional local tools by known name; see `toolchain::KNOWN_TOOLS`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, PathBuf>,
    #[serde(default, skip_serializing_if = "Policy::is_off")]
    pub isolation: Policy,
    pub targets: Vec<Target>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub id: String,
    pub root: PathBuf,
    pub language: Language,
    #[serde(default, skip_serializing_if = "TargetKind::is_cases")]
    pub kind: TargetKind,
    /// Language standard; C11 or C++17 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard: Option<Standard>,
    pub sources: Vec<PathBuf>,
    #[serde(default)]
    pub headers: Vec<PathBuf>,
    /// Declared files whose captured bytes are part of the test definition.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected: Vec<PathBuf>,
    #[serde(default)]
    pub include_dirs: Vec<PathBuf>,
    /// Preprocessor definitions, `NAME` or `NAME=value`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defines: Vec<String>,
    /// Profiles that must all run, with verified controls, for a clean result.
    #[serde(
        default = "default_profiles",
        skip_serializing_if = "is_default_profiles"
    )]
    pub profiles: Vec<Profile>,
    /// Profiles that are run when this build supports them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub optional_profiles: Vec<Profile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<Case>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuzz: Option<fuzz::Settings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<prove::Settings>,
    #[serde(default)]
    pub limits: Limits,
}

fn default_profiles() -> Vec<Profile> {
    vec![Profile::AsanUbsan]
}

fn is_default_profiles(profiles: &[Profile]) -> bool {
    profiles == [Profile::AsanUbsan]
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    C,
    Cpp,
}

/// What a `check` of the target does.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    /// Run the fixed cases under each profile.
    #[default]
    Cases,
    Fuzz,
    Proof,
}

impl TargetKind {
    fn is_cases(&self) -> bool {
        *self == Self::Cases
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Standard {
    #[serde(rename = "c99")]
    C99,
    #[serde(rename = "c11")]
    C11,
    #[serde(rename = "c17")]
    C17,
    #[serde(rename = "c23")]
    C23,
    #[serde(rename = "c++14")]
    Cpp14,
    #[serde(rename = "c++17")]
    Cpp17,
    #[serde(rename = "c++20")]
    Cpp20,
    #[serde(rename = "c++23")]
    Cpp23,
}

impl Standard {
    /// The value of the compiler's `-std=` option.
    pub fn flag(self) -> &'static str {
        match self {
            Self::C99 => "c99",
            Self::C11 => "c11",
            Self::C17 => "c17",
            Self::C23 => "c23",
            Self::Cpp14 => "c++14",
            Self::Cpp17 => "c++17",
            Self::Cpp20 => "c++20",
            Self::Cpp23 => "c++23",
        }
    }

    fn language(self) -> Language {
        match self {
            Self::C99 | Self::C11 | Self::C17 | Self::C23 => Language::C,
            Self::Cpp14 | Self::Cpp17 | Self::Cpp20 | Self::Cpp23 => Language::Cpp,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Standard input as text. At most one of `stdin`, `stdin_base64` and
    /// `stdin_file` may be set.
    #[serde(default)]
    pub stdin: String,
    /// Standard input as standard padded base64, for bytes JSON text cannot carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_base64: Option<String>,
    /// Standard input read from a file below the target root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_file: Option<PathBuf>,
    /// A further requirement for an otherwise successful observation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "expectation"
    )]
    pub expect: Option<ExpectedOutput>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExpectedOutput {
    pub stdout_sha256: String,
}

// Only omission disables the check. Require an object with exactly one
// member: serde's default Option and struct readers also accept null and
// positional arrays, respectively. JSON parsing already rejects duplicate keys.
fn expectation<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ExpectedOutput>, D::Error> {
    let mut fields = BTreeMap::<String, String>::deserialize(deserializer)?;
    let stdout_sha256 = fields
        .remove("stdout_sha256")
        .filter(|_| fields.is_empty())
        .ok_or_else(|| serde::de::Error::custom("expect requires only stdout_sha256"))?;
    Ok(Some(ExpectedOutput { stdout_sha256 }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub build_timeout_ms: u64,
    pub test_timeout_ms: u64,
    pub output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            build_timeout_ms: 30_000,
            test_timeout_ms: 5_000,
            output_bytes: 65_536,
        }
    }
}

pub fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

pub fn relative_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || path.as_os_str().len() > 1024
        || path.to_str().is_none_or(|s| s.contains('\0'))
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!(
            "expected a relative project path without traversal: {}",
            path.display()
        ));
    }
    Ok(())
}

pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    crate::files::read_file(file, limit)
}

/// `NAME` or `NAME=value`: a C identifier and at most 256 characters of value.
fn definition(value: &str) -> bool {
    let (name, body) = match value.split_once('=') {
        Some((name, body)) => (name, Some(body)),
        None => (value, None),
    };
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && name.len() <= 256
        && body.is_none_or(|body| body.chars().count() <= 256 && !body.contains('\0'))
}

impl Case {
    fn validate(&self) -> Result<()> {
        if self.args.len() > 16
            || self.args.iter().any(|a| a.len() > 4096 || a.contains('\0'))
            || self.stdin.len() > INLINE_INPUT_BYTES
        {
            return Err(format!(
                "case {} exceeds argument/input limits or contains a NUL argument",
                self.id
            ));
        }
        let sources = usize::from(!self.stdin.is_empty())
            + usize::from(self.stdin_base64.is_some())
            + usize::from(self.stdin_file.is_some());
        if sources > 1 {
            return Err(format!(
                "case {} may set only one of stdin, stdin_base64 and stdin_file",
                self.id
            ));
        }
        if let Some(path) = &self.stdin_file {
            relative_path(path)?;
        }
        if self
            .expect
            .as_ref()
            .is_some_and(|e| !crate::report::valid_digest(&e.stdout_sha256))
        {
            return Err(format!(
                "case {} expect.stdout_sha256 must be 64 lowercase hexadecimal characters",
                self.id
            ));
        }
        self.inline_input().map(|_| ())
    }

    /// Input carried by the configuration itself; `None` for `stdin_file`.
    pub fn inline_input(&self) -> Result<Option<Vec<u8>>> {
        if self.stdin_file.is_some() {
            return Ok(None);
        }
        let Some(encoded) = &self.stdin_base64 else {
            return Ok(Some(self.stdin.clone().into_bytes()));
        };
        // Reject oversized text before decoding it.
        if encoded.len() > INPUT_BYTES.div_ceil(3) * 4 {
            return Err(format!("case {} input exceeds 1 MiB", self.id));
        }
        let bytes = BASE64
            .decode(encoded)
            .map_err(|e| format!("case {} stdin_base64 is not valid base64: {e}", self.id))?;
        if bytes.len() > INPUT_BYTES {
            return Err(format!("case {} input exceeds 1 MiB", self.id));
        }
        Ok(Some(bytes))
    }

    /// The exact bytes this case receives on standard input. A file is read
    /// relative to the opened project directory, never through a symlink.
    pub fn input(&self, project: &Directory) -> Result<Vec<u8>> {
        match (self.inline_input()?, &self.stdin_file) {
            (Some(bytes), _) => Ok(bytes),
            (None, Some(path)) => project
                .read(path, INPUT_BYTES)
                .map_err(|e| format!("case {} stdin_file: {e}", self.id)),
            (None, None) => unreachable!("inline input is absent only for stdin_file"),
        }
    }
}

impl Target {
    /// Declared files are copied into the evidence directory, which may sit
    /// on a case-insensitive volume (the macOS default). Paths that are one
    /// name there, or where one file would have to be another's directory,
    /// are refused here instead of failing halfway through a snapshot.
    fn reject_folded_collisions(&self) -> Result<()> {
        let fold = |path: &Path| path.to_string_lossy().to_ascii_lowercase();
        let mut files: HashMap<String, &Path> = HashMap::new();
        for path in self.sources.iter().chain(&self.headers) {
            if let Some(other) = files.insert(fold(path), path) {
                return Err(format!(
                    "declared files {} and {} differ only by letter case; they would be one file on a case-insensitive volume",
                    other.display(),
                    path.display()
                ));
            }
        }
        let directories = self
            .sources
            .iter()
            .chain(&self.headers)
            .flat_map(|path| {
                path.ancestors()
                    .skip(1)
                    .map(move |dir| (dir, path.as_path()))
            })
            .chain(
                self.include_dirs
                    .iter()
                    .flat_map(|path| path.ancestors().map(move |dir| (dir, path.as_path()))),
            );
        for (directory, within) in directories {
            if let Some(file) = files.get(&fold(directory)) {
                return Err(format!(
                    "declared file {} is also a directory of {}",
                    file.display(),
                    within.display()
                ));
            }
        }
        Ok(())
    }

    /// The language standard the target is compiled as.
    pub fn standard(&self) -> Standard {
        self.standard.unwrap_or(match self.language {
            Language::C => Standard::C11,
            Language::Cpp => Standard::Cpp17,
        })
    }

    pub fn validate(&self) -> Result<()> {
        if !identifier(&self.id) {
            return Err(
                "target ID must use 1–64 letters, digits, dots, underscores or hyphens".into(),
            );
        }
        if self.sources.is_empty()
            || self.sources.len() > 64
            || self.sources.len() + self.headers.len() > 256
        {
            return Err(format!(
                "{} requires 1–64 sources and at most 256 total files",
                self.id
            ));
        }
        if self.include_dirs.len() > 16 {
            return Err("at most 16 include directories are supported".into());
        }
        let mut files = HashSet::new();
        for path in self.sources.iter().chain(&self.headers) {
            relative_path(path)?;
            if !files.insert(path) {
                return Err(format!("duplicate declared file: {}", path.display()));
            }
        }
        if self.protected.len() > files.len() {
            return Err("protected must be a subset of the declared files".into());
        }
        let mut protected = HashSet::new();
        for path in &self.protected {
            // Path equality normalizes repeated separators and embedded
            // dots. Require the exact spelling in sources or headers.
            if !files
                .iter()
                .any(|file| file.as_os_str() == path.as_os_str())
            {
                return Err("protected must name a declared source or header exactly".into());
            }
            if !protected.insert(path) {
                return Err("protected must not repeat a file".into());
            }
        }
        for path in &self.include_dirs {
            relative_path(path)?;
        }
        self.reject_folded_collisions()?;
        if self.standard().language() != self.language {
            return Err(format!(
                "{}: standard {} does not belong to the target language",
                self.id,
                self.standard().flag()
            ));
        }
        if self.defines.len() > 32 || !self.defines.iter().all(|define| definition(define)) {
            return Err(format!(
                "{}: at most 32 defines of the form NAME or NAME=value (value up to 256 characters) are supported",
                self.id
            ));
        }
        let mut profiles = HashSet::new();
        if self.profiles.is_empty()
            || !self
                .profiles
                .iter()
                .chain(&self.optional_profiles)
                .all(|profile| profiles.insert(profile))
        {
            return Err(format!(
                "{}: profiles must name at least one profile, and a profile may appear only once across profiles and optional_profiles",
                self.id
            ));
        }
        match self.kind {
            TargetKind::Cases => {
                if self.cases.is_empty() || self.cases.len() > 64 {
                    return Err("a target requires 1–64 cases".into());
                }
            }
            TargetKind::Fuzz | TargetKind::Proof => {
                if !self.cases.is_empty() {
                    return Err(format!(
                        "{}: cases belong to targets of kind cases",
                        self.id
                    ));
                }
            }
        }
        match (self.kind, &self.fuzz, &self.proof) {
            (TargetKind::Cases, None, None) => (),
            (TargetKind::Fuzz, Some(settings), None) => settings.validate()?,
            (TargetKind::Proof, None, Some(settings)) => settings.validate()?,
            _ => {
                return Err(format!(
                    "{}: fuzz settings belong to kind fuzz and proof settings to kind proof, each required there and absent elsewhere",
                    self.id
                ));
            }
        }
        let mut cases: HashMap<String, &str> = HashMap::new();
        let mut inline_bytes = 0usize;
        for case in &self.cases {
            if !identifier(&case.id) {
                return Err("case IDs must be valid and unique".into());
            }
            // Case IDs name evidence files and working directories.
            match cases.insert(case.id.to_ascii_lowercase(), &case.id) {
                Some(other) if other == case.id => {
                    return Err("case IDs must be valid and unique".into());
                }
                Some(other) => {
                    return Err(format!(
                        "case IDs {other} and {} differ only by letter case; they would be one file on a case-insensitive volume",
                        case.id
                    ));
                }
                None => (),
            }
            case.validate()?;
            inline_bytes += case.inline_input()?.map_or(0, |bytes| bytes.len());
        }
        if inline_bytes > TOTAL_INPUT_BYTES {
            return Err(format!("{}: case inputs exceed 16 MiB combined", self.id));
        }
        if !(100..=30_000).contains(&self.limits.test_timeout_ms)
            || !(100..=120_000).contains(&self.limits.build_timeout_ms)
            || !(1024..=1_048_576).contains(&self.limits.output_bytes)
        {
            return Err("limits require test_timeout_ms 100–30000, build_timeout_ms 100–120000, output_bytes 1024–1048576".into());
        }
        Ok(())
    }
}

/// A v1 file keeps exactly its v1 meaning: fields introduced later are refused
/// instead of being silently accepted under the old schema name.
fn reject_v2_fields(document: &Value) -> Result<()> {
    fn check(object: &Value, fields: &[&str]) -> Result<()> {
        // Positional arrays carry no names for this version check.
        if !object.is_object() {
            return Err("v1 targets and cases must be JSON objects".into());
        }
        match fields.iter().find(|field| object.get(**field).is_some()) {
            Some(field) => Err(format!("\"{field}\" requires schema {SCHEMA_V2}")),
            None => Ok(()),
        }
    }
    fn items<'a>(object: &'a Value, field: &str) -> impl Iterator<Item = &'a Value> {
        object
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    }
    check(document, &["tools", "isolation"])?;
    for target in items(document, "targets") {
        check(
            target,
            &[
                "kind",
                "standard",
                "defines",
                "protected",
                "profiles",
                "optional_profiles",
                "fuzz",
                "proof",
            ],
        )?;
        for case in items(target, "cases") {
            check(case, &["stdin_base64", "stdin_file", "expect"])?;
        }
    }
    Ok(())
}

impl Catalog {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_bounded(path, CONFIG_BYTES)?;
        // Duplicate keys are rejected before any field is interpreted.
        let document =
            crate::json::parse(&bytes).map_err(|e| format!("invalid target configuration: {e}"))?;
        match document.get("schema").and_then(Value::as_str) {
            Some(SCHEMA_V1) => reject_v2_fields(&document)?,
            Some(SCHEMA_V2) => (),
            _ => return Err("unsupported target configuration schema".into()),
        }
        let mut catalog: Self = serde_json::from_value(document)
            .map_err(|e| format!("invalid target configuration: {e}"))?;
        if !catalog.compiler.is_absolute() || !catalog.compiler.is_file() {
            return Err("compiler must be an absolute path to a Clang executable".into());
        }
        for (name, tool) in &catalog.tools {
            if !KNOWN_TOOLS.contains(&name.as_str()) {
                return Err(format!(
                    "unknown tool {name:?}; known tools: {}",
                    KNOWN_TOOLS.join(", ")
                ));
            }
            if !tool.is_absolute() || !tool.is_file() {
                return Err(format!(
                    "tool {name} must be an absolute path to an existing file"
                ));
            }
        }
        if catalog.targets.is_empty() || catalog.targets.len() > 64 {
            return Err("configuration requires 1–64 targets".into());
        }
        let base = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let mut ids = HashSet::new();
        for target in &mut catalog.targets {
            target.validate()?;
            if !ids.insert(target.id.clone()) {
                return Err(format!("duplicate target: {}", target.id));
            }
            target.root = base
                .join(&target.root)
                .canonicalize()
                .map_err(|e| format!("target {} root: {e}", target.id))?;
            if !target.root.is_dir() {
                return Err("target root must be a directory".into());
            }
        }
        Ok(catalog)
    }

    pub fn target(&self, id: &str) -> Result<Target> {
        self.targets
            .iter()
            .find(|t| t.id == id)
            .cloned()
            .ok_or_else(|| format!("unknown registered target: {id}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn paths_and_identifiers_are_bounded() {
        for path in ["", "../a.c", "/a.c", "a/../../b.c"] {
            assert!(relative_path(Path::new(path)).is_err());
        }
        assert!(relative_path(Path::new("src/a.c")).is_ok());
        for id in ["", "../report", "a b", "-bad"] {
            assert!(!identifier(id));
        }
        assert!(identifier("parser-1"));
    }

    #[test]
    fn malformed_config_and_special_files_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("targets.json");
        fs::write(&path, b"{\"schema\":").unwrap();
        assert!(Catalog::load(&path).is_err());
        fs::write(&path, vec![b' '; CONFIG_BYTES + 1]).unwrap();
        assert!(Catalog::load(&path).is_err());
        assert!(read_bounded(dir.path(), 1024).is_err());
        std::os::unix::fs::symlink("targets.json", dir.path().join("link")).unwrap();
        assert!(read_bounded(&dir.path().join("link"), CONFIG_BYTES).is_err());
        assert!(
            crate::files::Directory::open(dir.path())
                .unwrap()
                .read(Path::new("link"), CONFIG_BYTES)
                .is_err()
        );
    }

    struct Scratch {
        dir: tempfile::TempDir,
        tool: PathBuf,
    }

    impl Scratch {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("main.c"), "int main(void) { return 0; }\n").unwrap();
            let tool = dir.path().canonicalize().unwrap().join("tool");
            fs::write(&tool, "#!/bin/sh\n").unwrap();
            Self { dir, tool }
        }

        fn document(&self, schema: &str) -> Value {
            json!({"schema": schema, "compiler": self.tool, "targets": [{
                "id": "t", "root": ".", "language": "c", "sources": ["main.c"],
                "cases": [{"id": "one"}]
            }]})
        }

        fn load(&self, document: &Value) -> Result<Catalog> {
            self.load_text(&serde_json::to_string(document).unwrap())
        }

        fn load_text(&self, text: &str) -> Result<Catalog> {
            let path = self.dir.path().join("targets.json");
            fs::write(&path, text).unwrap();
            Catalog::load(&path)
        }
    }

    #[test]
    fn v1_files_keep_their_meaning_and_serialize_as_before() {
        let scratch = Scratch::new();
        let v1 = scratch.document(SCHEMA_V1);
        let catalog = scratch.load(&v1).unwrap();
        let target = &catalog.targets[0];
        assert_eq!(target.kind, TargetKind::Cases);
        assert_eq!(target.standard(), Standard::C11);
        assert_eq!(target.profiles, [Profile::AsanUbsan]);
        assert!(catalog.isolation.is_off() && catalog.tools.is_empty());
        // No field introduced by v2 appears when a v1-shaped target is written.
        let written = serde_json::to_value(target).unwrap();
        let mut keys: Vec<&str> = written
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "cases",
                "headers",
                "id",
                "include_dirs",
                "language",
                "limits",
                "root",
                "sources"
            ]
        );
        assert_eq!(
            written["cases"][0],
            json!({"id":"one","args":[],"stdin":""})
        );
        let written = serde_json::to_value(&catalog).unwrap();
        assert!(written.get("tools").is_none() && written.get("isolation").is_none());

        // Every later field is refused under the v1 schema name.
        type Edit = fn(&mut Value);
        let edits: [(&str, Edit); 13] = [
            ("tools", |d| d["tools"] = json!({})),
            ("isolation", |d| d["isolation"] = json!("off")),
            ("kind", |d| d["targets"][0]["kind"] = json!("cases")),
            ("standard", |d| d["targets"][0]["standard"] = json!("c11")),
            ("defines", |d| d["targets"][0]["defines"] = json!([])),
            ("protected", |d| d["targets"][0]["protected"] = json!([])),
            ("profiles", |d| {
                d["targets"][0]["profiles"] = json!(["asan-ubsan"])
            }),
            ("optional_profiles", |d| {
                d["targets"][0]["optional_profiles"] = json!([])
            }),
            ("fuzz", |d| d["targets"][0]["fuzz"] = json!(null)),
            ("proof", |d| d["targets"][0]["proof"] = json!(null)),
            ("stdin_base64", |d| {
                d["targets"][0]["cases"][0]["stdin_base64"] = json!("")
            }),
            ("stdin_file", |d| {
                d["targets"][0]["cases"][0]["stdin_file"] = json!("in")
            }),
            ("expect", |d| {
                d["targets"][0]["cases"][0]["expect"] = json!({"stdout_sha256":crate::digest(b"")})
            }),
        ];
        for (field, edit) in edits {
            let mut document = v1.clone();
            edit(&mut document);
            let error = scratch.load(&document).unwrap_err();
            assert!(
                error.contains(field) && error.contains(SCHEMA_V2),
                "{field}: {error}"
            );
            document["schema"] = json!(SCHEMA_V2);
            scratch
                .load(&document)
                .unwrap_or_else(|e| panic!("{field}: {e}"));
        }
        let mut other = v1.clone();
        other["schema"] = json!("boundscope.targets.v3");
        assert!(scratch.load(&other).unwrap_err().contains("unsupported"));
    }

    #[test]
    fn stdout_expectations_require_an_explicit_v2_object_and_a_canonical_digest() {
        let scratch = Scratch::new();
        let mut doc = scratch.document(SCHEMA_V2);
        let omitted = scratch.load(&doc).unwrap();
        let case = &omitted.targets[0].cases[0];
        assert!(case.expect.is_none());
        assert!(serde_json::to_value(case).unwrap().get("expect").is_none());
        let hash = crate::digest(b"test");
        for bad in [
            json!(null),
            json!({}),
            json!(false),
            json!([hash]),
            json!({"stdout_sha256":null}),
            json!({"stdout_sha256":42}),
            json!({"stdout_sha256":hash,"exit_code":1}),
            json!({"stdout_sha256":"g".repeat(64)}),
            json!({"stdout_sha256":"f".repeat(63)}),
            json!({"stdout_sha256":"f".repeat(65)}),
            json!({"stdout_sha256":hash.to_uppercase()}),
        ] {
            doc["targets"][0]["cases"][0]["expect"] = bad.clone();
            assert!(scratch.load(&doc).is_err(), "{bad}");
        }
        doc["targets"][0]["cases"][0]["expect"] = json!({"stdout_sha256":hash});
        let catalog = scratch.load(&doc).unwrap();
        let saved = serde_json::to_value(&catalog.targets[0].cases[0]).unwrap();
        assert_eq!(saved["expect"]["stdout_sha256"], hash);
        doc["schema"] = json!(SCHEMA_V1);
        for case in [
            json!({"id":"one","expect":null}),
            json!(["one",[],"",null,null,{"stdout_sha256":hash}]),
        ] {
            doc["targets"][0]["cases"][0] = case;
            assert!(scratch.load(&doc).is_err());
        }
    }

    #[test]
    fn protected_paths_are_exact_unique_declared_files_only() {
        let scratch = Scratch::new();
        let mut document = scratch.document(SCHEMA_V2);
        document["targets"][0]["headers"] = json!(["inc/limits.h"]);
        let load = |paths: Value| {
            let mut edited = document.clone();
            edited["targets"][0]["protected"] = paths;
            scratch.load(&edited)
        };
        let target = load(json!(["main.c", "inc/limits.h"]))
            .unwrap()
            .targets
            .remove(0);
        assert_eq!(target.protected.len(), 2);
        let omitted = scratch.load(&document).unwrap();
        let empty = load(json!([])).unwrap();
        assert_eq!(
            serde_json::to_value(omitted).unwrap(),
            serde_json::to_value(empty).unwrap()
        );
        for bad in [
            "",
            "../main.c",
            "/main.c",
            "MAIN.C",
            "other.c",
            "inc",
            "inc//limits.h",
            "inc/./limits.h",
        ] {
            let error = load(json!([bad])).unwrap_err();
            assert!(
                error.contains("declared source or header exactly"),
                "{error}"
            );
        }
        assert!(
            load(json!(["main.c", "main.c"]))
                .unwrap_err()
                .contains("repeat")
        );
        assert!(
            load(json!(vec!["main.c"; 257]))
                .unwrap_err()
                .contains("subset")
        );
    }

    #[test]
    fn duplicate_keys_are_rejected_at_every_depth() {
        let scratch = Scratch::new();
        let text = serde_json::to_string(&scratch.document(SCHEMA_V2)).unwrap();
        scratch.load_text(&text).unwrap();
        for (unique, duplicated) in [
            (
                "\"language\":\"c\"",
                "\"language\":\"cpp\",\"language\":\"c\"",
            ),
            ("\"id\":\"one\"", "\"id\":\"zero\",\"id\":\"one\""),
            ("\"targets\":", "\"compiler\":\"/bin/sh\",\"targets\":"),
        ] {
            assert_eq!(text.matches(unique).count(), 1, "{unique}");
            let error = scratch
                .load_text(&text.replace(unique, duplicated))
                .unwrap_err();
            assert!(error.contains("duplicate object key"), "{error}");
        }
    }

    #[test]
    fn v2_fields_are_bounded_and_validated() {
        let scratch = Scratch::new();
        let base = scratch.document(SCHEMA_V2);
        let rejected = |edit: &dyn Fn(&mut Value), expect: &str| {
            let mut document = base.clone();
            edit(&mut document);
            let error = scratch.load(&document).unwrap_err();
            assert!(error.contains(expect), "expected {expect:?} in {error:?}");
        };
        let accepted = |edit: &dyn Fn(&mut Value)| {
            let mut document = base.clone();
            edit(&mut document);
            scratch.load(&document).unwrap()
        };
        let target = |d: &mut Value, field: &str, value: Value| d["targets"][0][field] = value;

        // Tools: known names and absolute files only.
        rejected(
            &|d| d["tools"] = json!({"gdb": scratch.tool}),
            "unknown tool",
        );
        rejected(
            &|d| d["tools"] = json!({"cbmc": "relative/cbmc"}),
            "absolute path",
        );
        rejected(
            &|d| d["tools"] = json!({"cbmc": scratch.dir.path().canonicalize().unwrap()}),
            "absolute path",
        );
        let catalog = accepted(&|d| {
            d["tools"] = json!({"llvm-symbolizer": scratch.tool, "llvm-cov": scratch.tool});
            d["isolation"] = json!("auto");
        });
        assert_eq!(catalog.tools.len(), 2);
        assert_eq!(catalog.isolation, Policy::Auto);
        rejected(&|d| d["isolation"] = json!("sandbox"), "invalid");

        // Standards belong to one language.
        rejected(&|d| target(d, "standard", json!("c++20")), "standard");
        rejected(&|d| target(d, "standard", json!("c89")), "invalid");
        let cpp = accepted(&|d| {
            target(d, "language", json!("cpp"));
            target(d, "standard", json!("c++23"));
        });
        assert_eq!(cpp.targets[0].standard().flag(), "c++23");
        assert_eq!(
            accepted(&|d| target(d, "language", json!("cpp"))).targets[0].standard(),
            Standard::Cpp17
        );
        rejected(
            &|d| {
                target(d, "language", json!("cpp"));
                target(d, "standard", json!("c23"));
            },
            "standard",
        );

        // Definitions.
        for bad in ["", "1X", "A B", "=1", "A-B=1", "A\u{0}"] {
            rejected(&|d| target(d, "defines", json!([bad])), "defines");
        }
        rejected(
            &|d| target(d, "defines", json!([format!("A={}", "x".repeat(257))])),
            "defines",
        );
        rejected(&|d| target(d, "defines", json!(vec!["A"; 33])), "defines");
        let defined = accepted(&|d| {
            target(
                d,
                "defines",
                json!(["NDEBUG", "_GNU_SOURCE=1", "TEXT=a b=c", "EMPTY="]),
            )
        });
        assert_eq!(defined.targets[0].defines.len(), 4);

        // Profiles.
        rejected(&|d| target(d, "profiles", json!([])), "profiles");
        rejected(&|d| target(d, "profiles", json!(["asan"])), "invalid");
        rejected(
            &|d| target(d, "profiles", json!(["asan-ubsan", "asan-ubsan"])),
            "only once",
        );
        rejected(
            &|d| target(d, "optional_profiles", json!(["asan-ubsan"])),
            "only once",
        );
        let profiled = accepted(&|d| target(d, "optional_profiles", json!(["tsan", "coverage"])));
        assert_eq!(
            profiled.targets[0].optional_profiles,
            [Profile::Tsan, Profile::Coverage]
        );

        // Kind decides whether cases or settings are required.
        rejected(&|d| target(d, "kind", json!("fuzz")), "cases belong");
        rejected(
            &|d| {
                target(d, "kind", json!("fuzz"));
                target(d, "cases", json!([]));
            },
            "fuzz settings",
        );
        rejected(
            &|d| target(d, "fuzz", json!({"harness": "fuzz.c"})),
            "fuzz settings",
        );
        rejected(
            &|d| {
                target(d, "kind", json!("proof"));
                target(d, "cases", json!([]));
                target(d, "fuzz", json!({"harness": "fuzz.c"}));
            },
            "proof settings",
        );
        rejected(
            &|d| {
                target(d, "kind", json!("fuzz"));
                target(d, "cases", json!([]));
                target(d, "fuzz", json!({"harness": "../fuzz.c"}));
            },
            "traversal",
        );
        let fuzz = accepted(&|d| {
            target(d, "kind", json!("fuzz"));
            d["targets"][0].as_object_mut().unwrap().remove("cases");
            target(d, "fuzz", json!({"harness": "fuzz.c"}));
        });
        assert_eq!(fuzz.targets[0].kind, TargetKind::Fuzz);
        let proof = accepted(&|d| {
            target(d, "kind", json!("proof"));
            target(d, "cases", json!([]));
            target(d, "proof", json!({"harness": "proof.c"}));
        });
        assert_eq!(proof.targets[0].kind, TargetKind::Proof);
        rejected(&|d| target(d, "cases", json!([])), "1–64 cases");

        // Raised count limits still have an end.
        let cases =
            |n: usize| -> Value { (0..n).map(|i| json!({"id": format!("c{i}")})).collect() };
        accepted(&|d| target(d, "cases", cases(64)));
        rejected(&|d| target(d, "cases", cases(65)), "1–64 cases");
        let sources = |n: usize| -> Value { (0..n).map(|i| json!(format!("s{i}.c"))).collect() };
        accepted(&|d| target(d, "sources", sources(64)));
        rejected(&|d| target(d, "sources", sources(65)), "1–64 sources");
        rejected(
            &|d| {
                target(
                    d,
                    "headers",
                    (0..256).map(|i| json!(format!("h{i}.h"))).collect(),
                )
            },
            "256 total files",
        );
        let targets = |n: usize| -> Value {
            (0..n)
                .map(|i| {
                    let mut target = base["targets"][0].clone();
                    target["id"] = json!(format!("t{i}"));
                    target
                })
                .collect()
        };
        accepted(&|d| d["targets"] = targets(64));
        rejected(&|d| d["targets"] = targets(65), "1–64 targets");
    }

    #[test]
    fn names_that_collide_on_a_case_insensitive_volume_are_rejected_by_name() {
        let scratch = Scratch::new();
        let base = scratch.document(SCHEMA_V2);
        let error = |edit: &dyn Fn(&mut Value)| {
            let mut document = base.clone();
            edit(&mut document);
            scratch.load(&document).unwrap_err()
        };
        let cases = error(&|d| d["targets"][0]["cases"] = json!([{"id": "a"}, {"id": "A"}]));
        assert!(
            cases.starts_with("case IDs a and A differ only by letter case"),
            "{cases}"
        );
        let exact = error(&|d| d["targets"][0]["cases"] = json!([{"id": "a"}, {"id": "a"}]));
        assert_eq!(exact, "case IDs must be valid and unique");
        let files = error(&|d| {
            d["targets"][0]["sources"] = json!(["main.c", "src/Parse.c"]);
            d["targets"][0]["headers"] = json!(["SRC/parse.c"]);
        });
        assert!(
            files.starts_with(
                "declared files src/Parse.c and SRC/parse.c differ only by letter case"
            ),
            "{files}"
        );
        // One declared file cannot also be the directory of another, or an
        // include directory, in either letter case.
        let nested = error(&|d| d["targets"][0]["sources"] = json!(["main.c", "Main.c/part.c"]));
        assert_eq!(
            nested,
            "declared file main.c is also a directory of Main.c/part.c"
        );
        let include = error(&|d| d["targets"][0]["include_dirs"] = json!(["MAIN.C"]));
        assert_eq!(
            include,
            "declared file main.c is also a directory of MAIN.C"
        );
        // Names that differ by more than case, and shared directories, are fine.
        let mut document = base.clone();
        document["targets"][0]["sources"] = json!(["main.c", "src/a.c", "src/b.c"]);
        document["targets"][0]["include_dirs"] = json!(["src", "include"]);
        document["targets"][0]["cases"] = json!([{"id": "a"}, {"id": "a1"}, {"id": "A2"}]);
        scratch.load(&document).unwrap();
    }

    #[test]
    fn case_input_has_one_source_and_exact_bounded_bytes() {
        let scratch = Scratch::new();
        let base = scratch.document(SCHEMA_V2);
        let with_case = |case: Value| {
            let mut document = base.clone();
            document["targets"][0]["cases"] = json!([case]);
            scratch.load(&document)
        };
        let project = Directory::open(scratch.dir.path()).unwrap();
        let input = |case: Value| {
            let catalog = with_case(case).unwrap();
            catalog.targets[0].cases[0].input(&project)
        };

        assert_eq!(input(json!({"id":"a"})).unwrap(), b"");
        assert_eq!(
            input(json!({"id":"a","stdin":"text\n"})).unwrap(),
            b"text\n"
        );
        // Bytes JSON text cannot carry: NUL, invalid UTF-8, no trailing newline.
        let binary = [0u8, 255, 254, b'\n', 0, 128];
        assert_eq!(
            input(json!({"id":"a","stdin_base64": BASE64.encode(binary)})).unwrap(),
            binary
        );
        assert_eq!(input(json!({"id":"a","stdin_base64": ""})).unwrap(), b"");
        fs::create_dir(scratch.dir.path().join("inputs")).unwrap();
        fs::write(scratch.dir.path().join("inputs/seed.bin"), binary).unwrap();
        assert_eq!(
            input(json!({"id":"a","stdin_file":"inputs/seed.bin"})).unwrap(),
            binary
        );

        for (case, expect) in [
            (
                json!({"id":"a","stdin":"x","stdin_base64":"eA=="}),
                "only one",
            ),
            (
                json!({"id":"a","stdin":"x","stdin_file":"inputs/seed.bin"}),
                "only one",
            ),
            (
                json!({"id":"a","stdin_base64":"eA==","stdin_file":"inputs/seed.bin"}),
                "only one",
            ),
            (
                json!({"id":"a","stdin_base64":"not base64!"}),
                "not valid base64",
            ),
            (json!({"id":"a","stdin_base64":"eA"}), "not valid base64"),
            (json!({"id":"a","stdin_file":"../seed.bin"}), "traversal"),
            (json!({"id":"a","stdin_file":"/etc/hosts"}), "traversal"),
            (
                json!({"id":"a","stdin":"x".repeat(INLINE_INPUT_BYTES + 1)}),
                "limits",
            ),
        ] {
            let error = with_case(case).unwrap_err();
            assert!(error.contains(expect), "expected {expect:?} in {error:?}");
        }

        // A file is read through the opened project directory: no symlinks,
        // no special files, and never more than the input bound.
        std::os::unix::fs::symlink("seed.bin", scratch.dir.path().join("inputs/link")).unwrap();
        assert!(input(json!({"id":"a","stdin_file":"inputs/link"})).is_err());
        assert!(input(json!({"id":"a","stdin_file":"inputs"})).is_err());
        assert!(input(json!({"id":"a","stdin_file":"inputs/missing"})).is_err());
        fs::write(
            scratch.dir.path().join("inputs/large.bin"),
            vec![7u8; INPUT_BYTES + 1],
        )
        .unwrap();
        assert!(input(json!({"id":"a","stdin_file":"inputs/large.bin"})).is_err());
        fs::write(
            scratch.dir.path().join("inputs/limit.bin"),
            vec![7u8; INPUT_BYTES],
        )
        .unwrap();
        assert_eq!(
            input(json!({"id":"a","stdin_file":"inputs/limit.bin"}))
                .unwrap()
                .len(),
            INPUT_BYTES
        );
    }
}
