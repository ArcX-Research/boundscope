//! Structured findings from sanitizer reports on standard error.
//!
//! The text is produced by code under test, so it is treated as untrusted and
//! bounded: lines are clipped, stacks are capped, and a finding exists only
//! when BOTH the opening line of a report and its `SUMMARY:` line are present.
//! Any other diagnostic text is a fragment ([`has_fragment`]), which callers
//! must never report as a clean run.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};

/// Frames kept per stack; deeper frames are dropped.
pub const STACK_FRAMES: usize = 64;
/// Findings kept per process; later reports in the same stream are dropped.
pub const FINDINGS: usize = 64;
const RELATED_STACKS: usize = 4;
const LINE_BYTES: usize = 4096;
const FINGERPRINT_FORMAT: &str = "boundscope.finding.v1";
/// Version of the diagnostic-to-CWE table in [`weakness`]. Bump it when an
/// existing row changes; adding rows for a new sanitizer does not need it.
pub const CWE_MAPPING: &str = "boundscope.cwe.v1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    Read,
    Write,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub kind: AccessKind,
    /// Bytes accessed, when the report states it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Location {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// Project-relative for project files; otherwise as the report printed it.
    pub file: String,
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// Project-relative for project files; otherwise as the report printed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    /// The frame's source file is one of the target's declared files.
    pub in_project: bool,
}

/// A second stack a report attaches to its error, such as where memory was freed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Related {
    /// `freed`, `allocated` or `stack_frame`.
    pub label: String,
    pub frames: Vec<Frame>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub sanitizer: String,
    /// The sanitizer's own name for the error, from its summary line.
    pub kind: String,
    pub summary: String,
    /// A candidate weakness class for this diagnostic under [`CWE_MAPPING`];
    /// not a statement about the root cause.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
    /// The report's own explanation, without addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub stack: Vec<Frame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<Related>,
    /// Identity that survives unrelated edits; see [`fingerprint`].
    pub fingerprint: String,
}

/// How one sanitizer runtime announces a report. A profile lists the families
/// its instrumentation can produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Family {
    /// The runtime's name, as in `SUMMARY: <name>:`.
    pub sanitizer: &'static str,
    /// Text that marks the first line of a report.
    pub opening: &'static str,
    /// The opening line starts with `file:line:column` of the error.
    pub located_opening: bool,
}

pub const ADDRESS: Family = Family {
    sanitizer: "AddressSanitizer",
    opening: "ERROR: AddressSanitizer:",
    located_opening: false,
};

pub const UNDEFINED: Family = Family {
    sanitizer: "UndefinedBehaviorSanitizer",
    opening: ": runtime error:",
    located_opening: true,
};

/// Where the program under test was compiled from.
pub struct SourceContext<'a> {
    /// The evidence snapshot directory whose files were compiled.
    pub snapshot: &'a Path,
    /// Declared files, relative to `snapshot`.
    pub files: &'a [PathBuf],
}

/// Text from a sanitizer runtime. When it did not form a complete finding the
/// run still was not clean: this covers cut-off reports and the runtime's own
/// failures, such as `Flag parsing failed`, `is not supported on this
/// platform`, `DEADLYSIGNAL` and symbolizer warnings.
pub fn has_fragment(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        line.contains("Sanitizer:") || line.contains(": runtime error:") || runtime_line(line)
    })
}

/// `==<pid>==`, the prefix the runtimes put on their own messages.
fn runtime_line(line: &str) -> bool {
    line.trim_start().strip_prefix("==").is_some_and(|rest| {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        digits > 0 && rest[digits..].starts_with("==")
    })
}

/// Stable identity of a finding: lowercase hex of the first 16 bytes of
/// SHA-256 over `boundscope.finding.v1`, the sanitizer, the kind and the
/// function names of the top three project frames (the top three named frames
/// when no frame is in the project), separated by NUL. Addresses, line numbers
/// and paths are left out so unrelated edits do not change it.
pub fn fingerprint(sanitizer: &str, kind: &str, stack: &[Frame]) -> String {
    let named = |project_only: bool| {
        stack
            .iter()
            .filter(move |frame| frame.in_project || !project_only)
            .filter_map(|frame| frame.function.as_deref())
            .take(3)
            .collect::<Vec<_>>()
    };
    let mut functions = named(true);
    if functions.is_empty() {
        functions = named(false);
    }
    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_FORMAT);
    hasher.update([0]);
    hasher.update(sanitizer);
    hasher.update([0]);
    hasher.update(kind);
    hasher.update([0]);
    hasher.update(functions.join("\0"));
    hasher.finalize()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What a report says about the memory it complains about.
#[derive(Default)]
struct Placement<'a> {
    access: Option<AccessKind>,
    /// The faulting address is in the zero page.
    null_page: bool,
    /// The address belongs to a stack frame.
    on_stack: bool,
    /// The `is located ...` description, without addresses.
    region: Option<&'a str>,
}

/// The candidate weakness class of a diagnostic under [`CWE_MAPPING`], where
/// one fits without guessing. A buffer overflow is classified by its region
/// unless the report shows a read, which is CWE-125 wherever the object lives.
fn weakness(sanitizer: &str, kind: &str, placement: &Placement<'_>) -> Option<u32> {
    let read = placement.access == Some(AccessKind::Read);
    let region = placement.region.unwrap_or_default();
    Some(match sanitizer {
        "AddressSanitizer" => match kind {
            "heap-buffer-overflow"
            | "stack-buffer-overflow"
            | "dynamic-stack-buffer-overflow"
            | "global-buffer-overflow"
            | "intra-object-overflow"
            | "container-overflow"
                if read =>
            {
                125
            }
            "stack-buffer-underflow" if read => 127,
            "heap-buffer-overflow" => 122,
            "stack-buffer-overflow" | "dynamic-stack-buffer-overflow" => 121,
            "stack-buffer-underflow" => 124,
            "global-buffer-overflow" | "intra-object-overflow" | "container-overflow" => 787,
            "heap-use-after-free" => 416,
            "stack-use-after-return" => 562,
            "stack-use-after-scope" => 825,
            "double-free" => 415,
            "bad-free" if placement.on_stack || region.contains("global variable") => 590,
            "bad-free" if region.contains("inside of") => 761,
            "bad-free" => 763,
            "alloc-dealloc-mismatch" | "new-delete-type-mismatch" | "free-size-mismatch" => 762,
            "negative-size-param" => 195,
            "allocation-size-too-big" | "out-of-memory" | "rss-limit-exceeded" => 789,
            "calloc-overflow" | "reallocarray-overflow" | "pvalloc-overflow" => 190,
            "stack-overflow" => 674,
            "SEGV" if placement.null_page => 476,
            "SEGV" | "BUS" | "wild-jump" | "unknown-crash" => 119,
            "FPE" => 369,
            "ABRT" => 617,
            "initialization-order-fiasco" => 908,
            "invalid-pointer-pair" => 469,
            _ if kind.ends_with("-param-overlap") => 475,
            _ if kind.starts_with("invalid-") && kind.ends_with("-alignment") => 628,
            _ => return None,
        },
        "UndefinedBehaviorSanitizer" => match kind {
            "signed-integer-overflow" | "unsigned-integer-overflow" => 190,
            "integer-divide-by-zero" | "float-divide-by-zero" => 369,
            "invalid-shift-base" | "invalid-shift-exponent" => 1335,
            "null-pointer-use" | "invalid-null-argument" | "invalid-null-return" => 476,
            "out-of-bounds-index" | "local-out-of-bounds" => 129,
            "pointer-overflow" => 823,
            "float-cast-overflow" => 681,
            "implicit-integer-sign-change" => 195,
            "dynamic-type-mismatch" | "cfi-bad-type" => 843,
            "function-type-mismatch" => 686,
            "misaligned-pointer-use"
            | "alignment-assumption"
            | "invalid-bool-load"
            | "invalid-enum-load"
            | "unreachable-call"
            | "missing-return"
            | "invalid-builtin-use"
            | "non-positive-vla-index"
            | "undefined-behavior" => 758,
            _ if kind.starts_with("nullptr-") => 476,
            _ if kind.starts_with("implicit-") && kind.ends_with("-truncation") => 197,
            _ => return None,
        },
        _ => return None,
    })
}

fn clip(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn digits(text: &str) -> Option<u32> {
    (!text.is_empty() && text.len() <= 9 && text.bytes().all(|c| c.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

fn hexadecimal(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|c| c.is_ascii_hexdigit())
}

/// `path:line[:column]`, read from the right so paths may contain colons.
fn split_location(text: &str) -> Option<(&str, u32, Option<u32>)> {
    let (head, last) = text.rsplit_once(':')?;
    let last = digits(last)?;
    if head.is_empty() {
        return None;
    }
    match head.rsplit_once(':') {
        Some((path, line)) if !path.is_empty() && digits(line).is_some() => {
            Some((path, digits(line)?, Some(last)))
        }
        _ => Some((head, last, None)),
    }
}

/// Maps the paths a report prints onto the target's declared files.
struct Resolver {
    /// The snapshot directory with a trailing separator.
    prefix: String,
    /// File name of each declared file, and its path when that name is unique.
    names: Vec<(String, Option<String>)>,
}

impl Resolver {
    fn new(context: &SourceContext<'_>) -> Self {
        let mut prefix = context.snapshot.to_string_lossy().into_owned();
        if !prefix.ends_with('/') {
            prefix.push('/');
        }
        let mut names: Vec<(String, Option<String>)> = Vec::new();
        for file in context.files {
            let (Some(name), Some(path)) =
                (file.file_name().and_then(|n| n.to_str()), file.to_str())
            else {
                continue;
            };
            match names.iter_mut().find(|(known, _)| known == name) {
                Some(entry) => entry.1 = None,
                None => names.push((name.to_string(), Some(path.to_string()))),
            }
        }
        // Prefer the longest name when one declared name ends with another.
        names.sort_by_key(|entry| std::cmp::Reverse(entry.0.len()));
        Self { prefix, names }
    }

    /// The project-relative form of a path below the snapshot.
    fn relative(&self, path: &str) -> Option<String> {
        let rest = path.strip_prefix(&self.prefix)?;
        let mut parts: Vec<&str> = Vec::new();
        for part in Path::new(rest).components() {
            match part {
                Component::Normal(part) => parts.push(part.to_str()?),
                Component::CurDir => (),
                Component::ParentDir => {
                    parts.pop()?;
                }
                _ => return None,
            }
        }
        (!parts.is_empty()).then(|| parts.join("/"))
    }

    /// A printed file, as (file to record, whether it is a declared file).
    fn file(&self, printed: &str) -> (String, bool) {
        if let Some(relative) = self.relative(printed) {
            return (relative, true);
        }
        // Some symbolizers print only the file name.
        if !printed.contains('/') {
            if let Some((name, unique)) = self.names.iter().find(|(name, _)| name == printed) {
                return (unique.clone().unwrap_or_else(|| name.clone()), true);
            }
        }
        (clip(printed, 1024).to_string(), false)
    }

    fn strip<'a>(&self, text: &'a str) -> std::borrow::Cow<'a, str> {
        if text.contains(&self.prefix) {
            text.replace(&self.prefix, "").into()
        } else {
            text.into()
        }
    }
}

/// Remove trailing `(module+0xoffset)` and `(BuildId: ...)` groups.
fn strip_modules(mut tail: &str) -> &str {
    if let Some(start) = tail.rfind("(BuildId: ") {
        let inner = &tail[start + "(BuildId: ".len()..];
        if inner
            .strip_suffix(')')
            .is_some_and(|id| hexadecimal(id) && (start == 0 || tail[..start].ends_with(' ')))
        {
            tail = tail[..start].trim_end();
        }
    }
    if !tail.ends_with(')') {
        return tail;
    }
    // The module is the last complete group whose content ends in an offset.
    // Function names and paths may themselves contain parentheses.
    let candidates = tail
        .match_indices('(')
        .map(|(at, _)| at)
        .filter(|at| *at == 0 || tail[..*at].ends_with(' '))
        .collect::<Vec<_>>();
    for start in candidates.into_iter().rev() {
        let group = &tail[start..];
        let inner = &group[1..group.len() - 1];
        let offset = inner
            .rsplit_once("+0x")
            .is_some_and(|(module, offset)| !module.is_empty() && hexadecimal(offset));
        let mut depth = 0usize;
        let single = group.char_indices().all(|(at, c)| {
            match c {
                '(' => depth += 1,
                ')' => match depth.checked_sub(1) {
                    Some(next) => depth = next,
                    None => return false,
                },
                _ => (),
            }
            depth > 0 || at == group.len() - 1
        });
        if offset && single && depth == 0 {
            return tail[..start].trim_end();
        }
    }
    tail
}

fn frame(line: &str, resolver: &Resolver) -> Option<Frame> {
    let trimmed = line.trim_start();
    if trimmed.len() == line.len() {
        return None;
    }
    let rest = trimmed.strip_prefix('#')?;
    let count = rest.bytes().take_while(u8::is_ascii_digit).count();
    let index = digits(&rest[..count])?;
    let rest = rest[count..].strip_prefix(" 0x")?;
    let count = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
    if count == 0 {
        return None;
    }
    let tail = rest[count..].trim();
    let tail = tail.strip_prefix("in ").unwrap_or(tail).trim_start();
    let mut tail = strip_modules(tail);
    let mut located = true;
    if let Some((function, offset)) = tail.rsplit_once("+0x") {
        if hexadecimal(offset) {
            // `function+0xoffset`: the symbolizer had no source position.
            tail = function;
            located = false;
        }
    }
    let (function, location) = if located {
        split_frame(tail, resolver)
    } else {
        (tail, None)
    };
    let function = function.trim();
    let function =
        (!function.is_empty() && function != "??").then(|| clip(function, 512).to_string());
    let (file, line, column, in_project) = match location {
        Some((path, line, column)) if path != "??" => {
            let (file, in_project) = resolver.file(path);
            (Some(file), Some(line), column, in_project)
        }
        _ => (None, None, None, false),
    };
    Some(Frame {
        index,
        function,
        file,
        line,
        column,
        in_project,
    })
}

type Position<'a> = (&'a str, u32, Option<u32>);

/// Split `function location`, where both parts may contain spaces.
fn split_frame<'a>(tail: &'a str, resolver: &Resolver) -> (&'a str, Option<Position<'a>>) {
    let at_boundary = |at: usize| at == 0 || tail[..at].ends_with(' ');
    // A path below the snapshot, wherever its spaces are.
    if let Some(at) = tail.find(&resolver.prefix).filter(|at| at_boundary(*at)) {
        if let Some(position) = split_location(&tail[at..]) {
            return (&tail[..at], Some(position));
        }
    }
    // A bare declared file name, which may contain spaces too.
    for (name, _) in &resolver.names {
        for (at, _) in tail.rmatch_indices(name.as_str()) {
            let position = split_location(&tail[at..]);
            if at_boundary(at) && position.is_some_and(|(path, ..)| path == name) {
                return (&tail[..at], position);
            }
        }
    }
    // Any other absolute path.
    if let Some(at) = tail
        .find(" /")
        .map(|at| at + 1)
        .or(tail.starts_with('/').then_some(0))
    {
        if let Some(position) = split_location(&tail[at..]) {
            return (&tail[..at], Some(position));
        }
    }
    // A final `name:line` word.
    let at = tail.rfind(' ').map_or(0, |at| at + 1);
    match split_location(&tail[at..]) {
        Some(position) => (&tail[..at], Some(position)),
        None => (tail, None),
    }
}

enum Active {
    None,
    Primary,
    Related(usize),
}

struct Draft {
    family: Family,
    /// Position from a located opening line.
    opening: Option<(String, u32, Option<u32>)>,
    /// What the opening line says after the marker.
    message: String,
    access: Option<Access>,
    null_page: bool,
    stack: Vec<Frame>,
    related: Vec<Related>,
    region: Option<String>,
    variable: Option<String>,
    active: Active,
}

/// Drop address words such as `0x6020000000b0` and `[0x...,0x...)`.
fn without_addresses(text: &str) -> String {
    text.split_whitespace()
        .filter(|word| !word.trim_start_matches(['(', '[']).starts_with("0x"))
        .collect::<Vec<_>>()
        .join(" ")
}

impl Draft {
    fn open(family: Family, line: &str, resolver: &Resolver) -> Self {
        let (before, after) = line.split_once(family.opening).unwrap_or(("", line));
        let opening = family
            .located_opening
            .then(|| split_location(before.trim()))
            .flatten()
            .map(|(path, line, column)| (resolver.file(path).0, line, column));
        Self {
            family,
            opening,
            message: after.trim().to_string(),
            access: None,
            null_page: false,
            stack: Vec::new(),
            related: Vec::new(),
            region: None,
            variable: None,
            active: Active::Primary,
        }
    }

    fn frames(&mut self) -> Option<&mut Vec<Frame>> {
        match self.active {
            Active::None => None,
            Active::Primary => Some(&mut self.stack),
            Active::Related(index) => self.related.get_mut(index).map(|stack| &mut stack.frames),
        }
    }

    fn push(&mut self, frame: Frame) {
        if let Some(frames) = self.frames().filter(|frames| frames.len() < STACK_FRAMES) {
            frames.push(frame);
        }
    }

    /// A blank line ends the stack being read, once it has frames.
    fn blank(&mut self) {
        if self.frames().is_some_and(|frames| !frames.is_empty()) {
            self.active = Active::None;
        }
    }

    fn note(&mut self, line: &str, resolver: &Resolver) {
        let text = line.trim();
        if self.stack.is_empty() && self.access.is_none() {
            for (word, kind) in [("READ", AccessKind::Read), ("WRITE", AccessKind::Write)] {
                let sized = text
                    .strip_prefix(word)
                    .and_then(|rest| rest.strip_prefix(" of size "))
                    .map(|rest| rest.split(' ').next().and_then(|size| size.parse().ok()));
                if let Some(size) = sized {
                    self.access = Some(Access { kind, size });
                } else if text.contains(&format!("caused by a {word} memory access")) {
                    self.access = Some(Access { kind, size: None });
                }
            }
        }
        if text
            .to_ascii_lowercase()
            .contains("address points to the zero page")
        {
            self.null_page = true;
        }
        let label = if text.contains("freed by thread") {
            Some("freed")
        } else if text.contains("allocated by thread") {
            Some("allocated")
        } else if text.contains("is located in stack of thread") {
            Some("stack_frame")
        } else {
            None
        };
        if let Some(label) = label {
            self.active = Active::None;
            if self.related.len() < RELATED_STACKS {
                self.related.push(Related {
                    label: label.into(),
                    frames: Vec::new(),
                });
                self.active = Active::Related(self.related.len() - 1);
            }
        } else if let Some((_, placement)) = text.split_once(" is located ") {
            if self.region.is_none() {
                self.region = Some(without_addresses(&resolver.strip(placement)));
            }
        } else if text.contains("<== Memory access") && self.variable.is_none() {
            self.variable = Some(text.to_string());
        }
    }

    fn finish(self, summary: &str, resolver: &Resolver) -> Finding {
        let sanitizer = self.family.sanitizer;
        let summary = resolver.strip(summary.trim());
        // The kind is the summary's first word; anything else is not a kind.
        let kind = summary
            .split_whitespace()
            .next()
            .filter(|word| {
                word.len() <= 128
                    && word.starts_with(|c: char| c.is_ascii_alphabetic())
                    && word
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            })
            .unwrap_or("unknown")
            .to_string();
        let location = match self.opening {
            Some((file, line, column)) => Some(Location {
                function: self.stack.first().and_then(|frame| frame.function.clone()),
                file,
                line,
                column,
            }),
            None => self
                .stack
                .iter()
                .find(|frame| frame.in_project && frame.line.is_some())
                .or_else(|| self.stack.iter().find(|frame| frame.line.is_some()))
                .and_then(|frame| {
                    Some(Location {
                        function: frame.function.clone(),
                        file: frame.file.clone()?,
                        line: frame.line?,
                        column: frame.column,
                    })
                }),
        };
        let cwe = weakness(
            sanitizer,
            &kind,
            &Placement {
                access: self.access.as_ref().map(|access| access.kind),
                null_page: self.null_page,
                on_stack: self
                    .related
                    .iter()
                    .any(|stack| stack.label == "stack_frame"),
                region: self.region.as_deref(),
            },
        );
        let description = if self.family.located_opening {
            Some(self.message)
        } else {
            self.variable.or(self.region).or_else(|| {
                // Errors without a memory description: what the first line says.
                let text = self.message.split(" (pc ").next().unwrap_or_default();
                let text = text.split(" at pc ").next().unwrap_or_default();
                Some(text.trim_end_matches(':').to_string())
            })
        };
        let description = description
            .map(|text| clip(text.trim(), 512).to_string())
            .filter(|text| !text.is_empty());
        Finding {
            sanitizer: sanitizer.into(),
            cwe,
            fingerprint: fingerprint(sanitizer, &kind, &self.stack),
            kind,
            summary: clip(&summary, 2048).to_string(),
            access: self.access,
            location,
            description,
            stack: self.stack,
            related: self
                .related
                .into_iter()
                .filter(|stack| !stack.frames.is_empty())
                .collect(),
        }
    }
}

/// Complete findings in a process's standard error, in the order reported.
pub fn parse(stderr: &str, context: &SourceContext<'_>, families: &[Family]) -> Vec<Finding> {
    let resolver = Resolver::new(context);
    let mut findings = Vec::new();
    let mut current: Option<Draft> = None;
    for line in stderr.lines() {
        let line = clip(line, LINE_BYTES);
        let summary = current.as_ref().and_then(|draft| {
            line.trim()
                .strip_prefix("SUMMARY: ")?
                .strip_prefix(draft.family.sanitizer)?
                .strip_prefix(':')
        });
        if let Some(summary) = summary {
            let draft = current.take().expect("summary belongs to a draft");
            findings.push(draft.finish(summary, &resolver));
            if findings.len() == FINDINGS {
                break;
            }
            continue;
        }
        if let Some(family) = families.iter().find(|family| line.contains(family.opening)) {
            // A report that never reached its summary is not a finding.
            current = Some(Draft::open(*family, line, &resolver));
            continue;
        }
        let Some(draft) = &mut current else { continue };
        if let Some(frame) = frame(line, &resolver) {
            draft.push(frame);
        } else if line.trim().is_empty() {
            draft.blank();
        } else {
            draft.note(line, &resolver);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAMILIES: [Family; 2] = [ADDRESS, UNDEFINED];

    macro_rules! fixture {
        ($path:literal) => {
            include_str!(concat!("../tests/fixtures/diagnostics/", $path, ".stderr"))
        };
    }

    fn parse_in(stderr: &str, snapshot: &str, files: &[&str]) -> Vec<Finding> {
        let files: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
        parse(
            stderr,
            &SourceContext {
                snapshot: Path::new(snapshot),
                files: &files,
            },
            &FAMILIES,
        )
    }

    /// The fixtures were built from this snapshot directory.
    fn one(stderr: &str) -> Finding {
        let mut findings = parse_in(stderr, "/fixture/evidence staging/project", &["faults.c"]);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        findings.remove(0)
    }

    fn functions(frames: &[Frame]) -> Vec<&str> {
        frames
            .iter()
            .map(|frame| frame.function.as_deref().unwrap_or("-"))
            .collect()
    }

    #[test]
    fn diagnostics_need_both_error_and_summary() {
        let none = |text: &str| parse_in(text, "/s", &[]).is_empty();
        assert!(none("SUMMARY: AddressSanitizer: heap-buffer-overflow"));
        assert!(none("a.c:1:2: runtime error: signed integer overflow"));
        assert!(none("==1==ERROR: AddressSanitizer: heap-buffer-overflow"));
        // The summary of another sanitizer does not complete a report.
        assert!(none(
            "a.c:1:2: runtime error: x\nSUMMARY: AddressSanitizer: heap-buffer-overflow a.c:2"
        ));
        // A summary that precedes the error line belongs to no report.
        assert!(none(
            "SUMMARY: AddressSanitizer: heap-buffer-overflow a.c:2\n==1==ERROR: AddressSanitizer: heap-buffer-overflow"
        ));
        for text in [
            "SUMMARY: AddressSanitizer: heap-buffer-overflow",
            "a.c:1:2: runtime error: signed integer overflow",
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow",
        ] {
            assert!(has_fragment(text));
        }
        assert!(!has_fragment(
            "ordinary stderr\nwarning: nothing sanitary here\n"
        ));
        let asan = parse_in(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow\nSUMMARY: AddressSanitizer: heap-buffer-overflow a.c:2",
            "/s",
            &[],
        );
        assert_eq!(asan[0].kind, "heap-buffer-overflow");
        assert_eq!(asan[0].sanitizer, "AddressSanitizer");
        // Without an access line the class follows from the region alone.
        assert!(asan[0].stack.is_empty() && asan[0].access.is_none());
        assert_eq!(asan[0].cwe, Some(122));
        let ubsan = parse_in(
            "a.c:1:2: runtime error: signed integer overflow\nSUMMARY: UndefinedBehaviorSanitizer: undefined-behavior a.c:1:2",
            "/s",
            &[],
        );
        assert_eq!(ubsan[0].sanitizer, "UndefinedBehaviorSanitizer");
        // Without report_error_type the summary names no check, so only the
        // general class is claimed.
        assert_eq!(ubsan[0].kind, "undefined-behavior");
        assert_eq!(ubsan[0].cwe, Some(758));
        assert_eq!(
            ubsan[0].description.as_deref(),
            Some("signed integer overflow")
        );
    }

    #[test]
    fn real_reports_from_three_toolchains_parse_to_the_same_finding() {
        let atos = one(fixture!("apple-clang-21-atos/use-after-free"));
        let symbolizer = one(fixture!("llvm-23-symbolizer/use-after-free"));
        let linux = one(fixture!("linux-clang-18/use-after-free"));
        for finding in [&atos, &symbolizer, &linux] {
            assert_eq!(finding.sanitizer, "AddressSanitizer");
            assert_eq!(finding.kind, "heap-use-after-free");
            assert_eq!(finding.cwe, Some(416));
            assert_eq!(
                finding.access,
                Some(Access {
                    kind: AccessKind::Read,
                    size: Some(4)
                })
            );
            assert_eq!(
                finding.description.as_deref(),
                Some("0 bytes inside of 16-byte region")
            );
            assert_eq!(&functions(&finding.stack)[..2], ["read_after_free", "main"]);
            assert!(finding.stack[0].in_project && finding.stack[1].in_project);
            assert!(finding.stack[2..].iter().all(|frame| !frame.in_project));
            let location = finding.location.as_ref().unwrap();
            assert_eq!(location.function.as_deref(), Some("read_after_free"));
            assert_eq!((location.file.as_str(), location.line), ("faults.c", 23));
            let labels: Vec<&str> = finding.related.iter().map(|r| r.label.as_str()).collect();
            assert_eq!(labels, ["freed", "allocated"]);
            assert_eq!(
                &functions(&finding.related[0].frames)[..3],
                ["free", "release", "main"]
            );
            assert!(!finding.related[0].frames[0].in_project);
            assert_eq!(finding.related[0].frames[1].line, Some(27));
            assert_eq!(
                &functions(&finding.related[1].frames)[..2],
                ["malloc", "main"]
            );
            // No snapshot path survives in the structured part.
            let structured = serde_json::to_string(finding).unwrap();
            assert!(!structured.contains("/fixture/evidence"), "{structured}");
        }
        // Only the symbolizer formats carry columns.
        assert_eq!(atos.location.as_ref().unwrap().column, None);
        assert_eq!(symbolizer.location.as_ref().unwrap().column, Some(12));
        assert_eq!(linux.location.as_ref().unwrap().column, Some(12));
        assert_eq!(
            atos.summary,
            "heap-use-after-free faults.c:23 in read_after_free"
        );
        assert_eq!(
            linux.summary,
            "heap-use-after-free faults.c:23:12 in read_after_free"
        );
        // Frames without a function (Linux libc) keep their index and nothing invented.
        let unnamed = linux.stack.iter().find(|f| f.function.is_none()).unwrap();
        assert_eq!(
            (unnamed.index, &unnamed.file, unnamed.line),
            (2, &None, None)
        );
        assert_eq!(
            linux.stack.last().unwrap().function.as_deref(),
            Some("_start")
        );
        // The identity ignores addresses, lines, columns and the symbolizer.
        assert_eq!(atos.fingerprint, symbolizer.fingerprint);
        assert_eq!(atos.fingerprint, linux.fingerprint);
        assert_eq!(atos.fingerprint, "e1ad32c356cde5219eeeb0dce9d90646");

        for (write, signed) in [
            (
                fixture!("apple-clang-21-atos/heap-overflow-write"),
                fixture!("apple-clang-21-atos/signed-overflow"),
            ),
            (
                fixture!("llvm-23-symbolizer/heap-overflow-write"),
                fixture!("llvm-23-symbolizer/signed-overflow"),
            ),
            (
                fixture!("linux-clang-18/heap-overflow-write"),
                fixture!("linux-clang-18/signed-overflow"),
            ),
        ] {
            let write = one(write);
            assert_eq!(
                (write.kind.as_str(), write.cwe),
                ("heap-buffer-overflow", Some(122))
            );
            assert_eq!(write.access.as_ref().unwrap().kind, AccessKind::Write);
            assert_eq!(
                write.fingerprint,
                one(fixture!("linux-clang-18/heap-overflow-write")).fingerprint
            );
            assert_ne!(write.fingerprint, atos.fingerprint);
            let signed = one(signed);
            assert_eq!(signed.sanitizer, "UndefinedBehaviorSanitizer");
            assert_eq!(
                (signed.kind.as_str(), signed.cwe),
                ("signed-integer-overflow", Some(190))
            );
            assert_eq!(
                signed.description.as_deref(),
                Some("signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'")
            );
            assert_eq!(
                signed.location,
                Some(Location {
                    function: Some("add_one".into()),
                    file: "faults.c".into(),
                    line: 49,
                    column: Some(20)
                })
            );
            assert_eq!(signed.summary, "signed-integer-overflow faults.c:49:20");
            assert_eq!(&functions(&signed.stack)[..2], ["add_one", "main"]);
            assert_eq!(
                signed.fingerprint,
                one(fixture!("linux-clang-18/signed-overflow")).fingerprint
            );
        }
    }

    #[test]
    fn each_sanitizer_kind_maps_to_its_weakness_class() {
        let expected: [(&str, &str, Option<u32>, &str); 10] = [
            (
                fixture!("llvm-23-symbolizer/heap-overflow-read"),
                "heap-buffer-overflow",
                Some(125),
                "read_past_end",
            ),
            (
                fixture!("llvm-23-symbolizer/global-overflow"),
                "global-buffer-overflow",
                Some(125),
                "global_read",
            ),
            (
                fixture!("apple-clang-21-atos/stack-overflow"),
                "stack-buffer-overflow",
                Some(121),
                "stack_write",
            ),
            (
                fixture!("apple-clang-21-atos/double-free"),
                "double-free",
                Some(415),
                "release",
            ),
            (
                fixture!("apple-clang-21-atos/wild-read"),
                "SEGV",
                Some(476),
                "wild_read",
            ),
            (
                fixture!("linux-clang-18/wild-read"),
                "SEGV",
                Some(476),
                "wild_read",
            ),
            (
                fixture!("linux-clang-18/divide-by-zero"),
                "integer-divide-by-zero",
                Some(369),
                "divide",
            ),
            (
                fixture!("linux-clang-18/null-store"),
                "null-pointer-use",
                Some(476),
                "store_null",
            ),
            (
                fixture!("llvm-23-symbolizer/shift"),
                "invalid-shift-exponent",
                Some(1335),
                "shift_left",
            ),
            (
                fixture!("llvm-23-symbolizer/index"),
                "out-of-bounds-index",
                Some(129),
                "index_table",
            ),
        ];
        for (stderr, kind, cwe, function) in expected {
            let finding = one(stderr);
            assert_eq!((finding.kind.as_str(), finding.cwe), (kind, cwe));
            let location = finding.location.as_ref().expect(kind);
            assert_eq!(location.function.as_deref(), Some(function), "{kind}");
            assert_eq!(location.file, "faults.c");
        }
        let global = one(fixture!("llvm-23-symbolizer/global-overflow"));
        assert_eq!(
            global.description.as_deref(),
            Some("0 bytes after global variable 'table' defined in 'faults.c:12' of size 16")
        );
        let stack = one(fixture!("apple-clang-21-atos/stack-overflow"));
        assert_eq!(
            stack.description.as_deref(),
            Some(
                "[32, 40) 'buffer' (line 31) <== Memory access at offset 40 overflows this variable"
            )
        );
        assert_eq!(stack.related[0].label, "stack_frame");
        assert_eq!(stack.related[0].frames[0].line, Some(30));
        let segv = one(fixture!("apple-clang-21-atos/wild-read"));
        assert_eq!(
            segv.access,
            Some(Access {
                kind: AccessKind::Read,
                size: None
            })
        );
        assert_eq!(
            segv.description.as_deref(),
            Some("SEGV on unknown address 0x000000000010")
        );
        // The first project frame is the location, not the runtime's `free`.
        let double = one(fixture!("apple-clang-21-atos/double-free"));
        assert_eq!(functions(&double.stack)[0], "free");
        assert_eq!(double.location.as_ref().unwrap().line, 27);
    }

    fn fixture_directory(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/diagnostics")
            .join(name)
    }

    #[test]
    fn every_canary_report_from_both_macos_compilers_yields_its_summary_kind() {
        // 77 real reports, one per detected sanitizer check and compiler. `expected.tsv`
        // was made from their SUMMARY lines with text tools, not this parser.
        let root = fixture_directory("canaries");
        let sources: Vec<PathBuf> = std::fs::read_to_string(root.join("sources.txt"))
            .unwrap()
            .lines()
            .map(PathBuf::from)
            .collect();
        let context = SourceContext {
            snapshot: Path::new("/fixture/lab/canaries"),
            files: &sources,
        };
        let expected = std::fs::read_to_string(root.join("expected.tsv")).unwrap();
        let mut kinds = std::collections::BTreeSet::new();
        for line in expected.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            let [name, sanitizer, kind] = fields[..] else {
                panic!("malformed index line: {line}");
            };
            let text = std::fs::read_to_string(root.join(format!("{name}.stderr"))).unwrap();
            let findings = parse(&text, &context, &FAMILIES);
            assert_eq!(findings.len(), 1, "{name}: {findings:#?}");
            let finding = &findings[0];
            assert_eq!(
                (finding.sanitizer.as_str(), finding.kind.as_str()),
                (sanitizer, kind),
                "{name}"
            );
            assert!(
                !finding.stack.is_empty() && finding.stack.len() <= STACK_FRAMES,
                "{name}: {} frames",
                finding.stack.len()
            );
            assert_eq!(finding.fingerprint.len(), 32, "{name}");
            // A located finding names the canary source relative to the snapshot.
            if let Some(location) = &finding.location {
                assert!(
                    !location.file.contains("/fixture/lab/canaries"),
                    "{name}: {}",
                    location.file
                );
            }
            assert!(
                !finding.summary.contains("/fixture/lab/canaries/"),
                "{name}: {}",
                finding.summary
            );
            kinds.insert(format!("{sanitizer}:{kind}"));
        }
        assert_eq!(expected.lines().count(), 77);
        assert_eq!(kinds.len(), 34, "{kinds:?}");
        // A bad downcast is only caught because C++ builds add `vptr`.
        assert!(kinds.contains("UndefinedBehaviorSanitizer:dynamic-type-mismatch"));
    }

    #[test]
    fn runtime_failures_and_warnings_are_never_findings_and_never_clean() {
        let read = |name: &str| {
            std::fs::read_to_string(fixture_directory("runtime").join(format!("{name}.stderr")))
                .unwrap()
        };
        // The runtime refused its options, lacks a feature, or only warned.
        for name in [
            "flag-parsing-failed",
            "leaks-unsupported",
            "allocator-warning",
        ] {
            let text = read(name);
            assert!(parse_in(&text, "/s", &[]).is_empty(), "{name}");
            assert!(has_fragment(&text), "{name}");
        }
        for line in [
            "==62196==WARNING: Can't read from symbolizer at fd 3",
            "==62196==WARNING: atos failed to symbolize address \"0x10471ca40\"",
            "==1==ABORTING",
            "AddressSanitizer:DEADLYSIGNAL",
            "  ==7==ERROR: something",
        ] {
            assert!(has_fragment(line), "{line}");
            assert!(parse_in(line, "/s", &[]).is_empty(), "{line}");
        }
        // Text that merely resembles the runtime's prefix is not a fragment.
        for line in ["== results ==", "==abc==", "a == b", "====", "==12= ="] {
            assert!(!has_fragment(line), "{line}");
        }
        // With symbolization off a report is still complete; frames are unnamed.
        let unsymbolized = parse_in(&read("symbolize-off"), "/fixture/lab/canaries", &[]);
        assert_eq!(unsymbolized.len(), 1);
        assert_eq!(unsymbolized[0].kind, "heap-buffer-overflow");
        assert!(unsymbolized[0].stack.len() >= 3);
        assert!(
            unsymbolized[0]
                .stack
                .iter()
                .all(|frame| frame.function.is_none() && frame.file.is_none())
        );
        assert!(unsymbolized[0].location.is_none());
        // A report followed by an abort is the same finding.
        let aborted = parse_in(
            &read("abort-on-error"),
            "/fixture/lab/canaries",
            &["asan_heap_overflow.c"],
        );
        assert_eq!(aborted.len(), 1);
        assert_eq!(functions(&aborted[0].stack)[..2], ["store", "main"]);
        assert_eq!(
            aborted[0].location.as_ref().unwrap().file,
            "asan_heap_overflow.c"
        );
    }

    #[test]
    fn several_reports_in_one_stream_are_kept_in_order_up_to_the_bound() {
        let overflow = fixture!("llvm-23-symbolizer/signed-overflow");
        let shift = fixture!("llvm-23-symbolizer/shift");
        let heap = fixture!("llvm-23-symbolizer/heap-overflow-read");
        let stream = format!("{overflow}{shift}program output\n{overflow}{heap}");
        let findings = parse_in(&stream, "/fixture/evidence staging/project", &["faults.c"]);
        let kinds: Vec<&str> = findings.iter().map(|f| f.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "signed-integer-overflow",
                "invalid-shift-exponent",
                "signed-integer-overflow",
                "heap-buffer-overflow"
            ]
        );
        assert_eq!(findings[0].fingerprint, findings[2].fingerprint);
        assert_ne!(findings[0].fingerprint, findings[1].fingerprint);
        assert_eq!(findings[3].cwe, Some(125));
        // A flood of reports is cut at the bound instead of growing the result.
        let flood = overflow.repeat(FINDINGS + 9);
        assert_eq!(
            parse_in(&flood, "/fixture/evidence staging/project", &["faults.c"]).len(),
            FINDINGS
        );
    }

    #[test]
    fn older_placement_wording_is_read_like_the_current_one() {
        let current = fixture!("llvm-23-symbolizer/heap-overflow-read");
        assert!(current.contains(" bytes after "), "fixture wording changed");
        let older = current.replace(" bytes after ", " bytes to the right of ");
        let (now, then) = (one(current), one(&older));
        assert_eq!(
            then.description.as_deref().unwrap(),
            now.description
                .as_deref()
                .unwrap()
                .replace(" after ", " to the right of ")
        );
        assert_eq!(
            (then.kind, then.cwe, then.fingerprint),
            (now.kind, now.cwe, now.fingerprint)
        );
    }

    #[test]
    fn weakness_candidates_follow_the_versioned_table() {
        assert_eq!(CWE_MAPPING, "boundscope.cwe.v1");
        let facts = |access: Option<AccessKind>| Placement {
            access,
            ..Placement::default()
        };
        let asan = |kind: &str, access: Option<AccessKind>| {
            weakness("AddressSanitizer", kind, &facts(access))
        };
        let (read, write) = (Some(AccessKind::Read), Some(AccessKind::Write));
        // Overflows: by region, except that a read is an out-of-bounds read.
        for (kind, written, unknown) in [
            ("heap-buffer-overflow", 122, 122),
            ("stack-buffer-overflow", 121, 121),
            ("dynamic-stack-buffer-overflow", 121, 121),
            ("global-buffer-overflow", 787, 787),
            ("intra-object-overflow", 787, 787),
            ("container-overflow", 787, 787),
        ] {
            assert_eq!(asan(kind, write), Some(written), "{kind}");
            assert_eq!(asan(kind, None), Some(unknown), "{kind}");
            assert_eq!(asan(kind, read), Some(125), "{kind}");
        }
        assert_eq!(asan("stack-buffer-underflow", write), Some(124));
        assert_eq!(asan("stack-buffer-underflow", read), Some(127));
        for (kind, cwe) in [
            ("heap-use-after-free", 416),
            ("stack-use-after-return", 562),
            ("stack-use-after-scope", 825),
            ("double-free", 415),
            ("alloc-dealloc-mismatch", 762),
            ("new-delete-type-mismatch", 762),
            ("memcpy-param-overlap", 475),
            ("strcpy-param-overlap", 475),
            ("negative-size-param", 195),
            ("allocation-size-too-big", 789),
            ("out-of-memory", 789),
            ("calloc-overflow", 190),
            ("invalid-aligned-alloc-alignment", 628),
            ("stack-overflow", 674),
            ("BUS", 119),
            ("SEGV", 119),
            ("unknown-crash", 119),
            ("FPE", 369),
            ("ABRT", 617),
            ("initialization-order-fiasco", 908),
            ("invalid-pointer-pair", 469),
        ] {
            assert_eq!(asan(kind, None), Some(cwe), "{kind}");
        }
        // A crash is a null dereference only when the report says so.
        let null = Placement {
            null_page: true,
            ..Placement::default()
        };
        assert_eq!(weakness("AddressSanitizer", "SEGV", &null), Some(476));
        // A free of memory that is not a heap block, by what the report locates.
        let placed = |on_stack: bool, region: &'static str| Placement {
            on_stack,
            region: (!region.is_empty()).then_some(region),
            ..Placement::default()
        };
        let bad_free =
            |placement: Placement<'_>| weakness("AddressSanitizer", "bad-free", &placement);
        assert_eq!(bad_free(placed(true, "")), Some(590));
        assert_eq!(
            bad_free(placed(false, "0 bytes inside of global variable 'g'")),
            Some(590)
        );
        assert_eq!(
            bad_free(placed(false, "8 bytes inside of 16-byte region")),
            Some(761)
        );
        assert_eq!(bad_free(placed(false, "")), Some(763));
        // No class is claimed where the table has none.
        for kind in [
            "TRAP",
            "ILL",
            "odr-violation",
            "use-after-poison",
            "unknown",
            "16",
        ] {
            assert_eq!(asan(kind, None), None, "{kind}");
        }
        let ubsan = |kind: &str| weakness("UndefinedBehaviorSanitizer", kind, &facts(None));
        for (kind, cwe) in [
            ("signed-integer-overflow", 190),
            ("unsigned-integer-overflow", 190),
            ("integer-divide-by-zero", 369),
            ("float-divide-by-zero", 369),
            ("invalid-shift-base", 1335),
            ("invalid-shift-exponent", 1335),
            ("null-pointer-use", 476),
            ("invalid-null-argument", 476),
            ("invalid-null-return", 476),
            ("nullptr-with-offset", 476),
            ("out-of-bounds-index", 129),
            ("local-out-of-bounds", 129),
            ("pointer-overflow", 823),
            ("float-cast-overflow", 681),
            ("implicit-unsigned-integer-truncation", 197),
            ("implicit-signed-integer-truncation", 197),
            ("implicit-integer-sign-change", 195),
            ("dynamic-type-mismatch", 843),
            ("function-type-mismatch", 686),
            ("misaligned-pointer-use", 758),
            ("invalid-bool-load", 758),
            ("invalid-enum-load", 758),
            ("unreachable-call", 758),
            ("missing-return", 758),
            ("invalid-builtin-use", 758),
            ("non-positive-vla-index", 758),
            ("undefined-behavior", 758),
        ] {
            assert_eq!(ubsan(kind), Some(cwe), "{kind}");
        }
        assert_eq!(ubsan("insufficient-object-size"), None);
        assert_eq!(ubsan("heap-buffer-overflow"), None);
        // Other runtimes get rows when their profile is added.
        assert_eq!(
            weakness("ThreadSanitizer", "double-free", &facts(None)),
            None
        );
    }

    #[test]
    fn a_report_without_symbols_still_yields_a_named_stack() {
        // Real output of a run where the macOS symbolizer failed.
        let findings = parse_in(
            fixture!("llvm-23-atos-failed/control-heap-buffer-overflow"),
            "/fixture/evidence staging/controls",
            &["asan-ubsan.c"],
        );
        let finding = &findings[0];
        assert_eq!(finding.kind, "heap-buffer-overflow");
        assert_eq!(finding.cwe, Some(122));
        assert_eq!(
            functions(&finding.stack),
            [
                "boundscope_control_store(unsigned char volatile*, unsigned long)",
                "main",
                "start"
            ]
        );
        assert!(
            finding
                .stack
                .iter()
                .all(|f| !f.in_project && f.file.is_none())
        );
        assert_eq!(finding.location, None);
        assert_eq!(
            functions(&finding.related[0].frames),
            ["malloc", "main", "start"]
        );
        // With no project frame, the top named frames identify the finding.
        assert_eq!(
            finding.fingerprint,
            fingerprint("AddressSanitizer", "heap-buffer-overflow", &finding.stack)
        );
    }

    #[test]
    fn frames_with_spaces_parentheses_and_traversal_are_split_correctly() {
        let resolver = Resolver::new(&SourceContext {
            snapshot: Path::new("/store (old)/.evidence-1/project"),
            files: &[
                PathBuf::from("src/my file.c"),
                PathBuf::from("src/util.c"),
                PathBuf::from("lib/util.c"),
            ],
        });
        let parsed = |line: &str| frame(line, &resolver).unwrap();
        let named = |line: &str| {
            let frame = parsed(line);
            (
                frame.function.unwrap_or_default(),
                frame.file,
                frame.line,
                frame.column,
                frame.in_project,
            )
        };
        assert_eq!(
            named(
                "    #0 0x1 in ns::f(unsigned long, char const*) /store (old)/.evidence-1/project/src/my file.c:7:3"
            ),
            (
                "ns::f(unsigned long, char const*)".into(),
                Some("src/my file.c".into()),
                Some(7),
                Some(3),
                true
            )
        );
        // A bare name is resolved only when it is unique among declared files.
        assert_eq!(
            named("    #1 0x1 in main my file.c:9"),
            (
                "main".into(),
                Some("src/my file.c".into()),
                Some(9),
                None,
                true
            )
        );
        assert_eq!(
            named("    #1 0x1 in main util.c:9"),
            ("main".into(), Some("util.c".into()), Some(9), None, true)
        );
        // Paths outside the snapshot, including escapes from it, are not project files.
        assert_eq!(
            named("    #2 0x1 in g /usr/include/c++/v1/string view:12:5"),
            (
                "g".into(),
                Some("/usr/include/c++/v1/string view".into()),
                Some(12),
                Some(5),
                false
            )
        );
        assert!(!named("    #2 0x1 in g /store (old)/.evidence-1/project/../../secret.c:1:1").4);
        assert_eq!(
            named("    #2 0x1 in g /store (old)/.evidence-1/project/src/../lib/util.c:4:1").1,
            Some("lib/util.c".into())
        );
        // Module groups, build identifiers and offsets are removed, even when
        // the module path or the function contains parentheses.
        for (line, function) in [
            ("    #3 0x1 in start+0x1b4c (dyld:arm64e+0x1fdfc)", "start"),
            (
                "    #3 0x1 in malloc (/store (old)/.work-1/asan-ubsan/program+0xd3144) (BuildId: 9d7ea377)",
                "malloc",
            ),
            (
                "    #3 0x1 in (anonymous namespace)::run() (/opt/app (beta)/bin/tool:arm64+0x10)",
                "(anonymous namespace)::run()",
            ),
            (
                "    #3 0x1 in decltype(auto) (anonymous namespace)::f<int>(int) (/lib/x.so+0x1)",
                "decltype(auto) (anonymous namespace)::f<int>(int)",
            ),
            (
                "    #3 0x1 in operator+(A const&, A const&)+0x20 (/lib/x.so+0x1)",
                "operator+(A const&, A const&)",
            ),
        ] {
            let frame = parsed(line);
            assert_eq!(frame.function.as_deref(), Some(function), "{line}");
            assert_eq!(
                (frame.file, frame.line, frame.in_project),
                (None, None, false)
            );
        }
        let unnamed = parsed(
            "    #4 0xffff935e84c0  (/lib/aarch64-linux-gnu/libc.so.6+0x284c0) (BuildId: 0f82d833)",
        );
        assert_eq!(
            (unnamed.index, unnamed.function, unnamed.file),
            (4, None, None)
        );
        assert_eq!(parsed("    #5 0x1 in ?? ??:0").function, None);
        // Not frames: no indentation, no index, no address, absurd numbers.
        for line in [
            "#0 0x1 in main a.c:1",
            "    # 0x1 in main",
            "    #0 main a.c:1",
            "    #0 0xzz in main",
            "    #99999999999999999999 0x1 in main",
            "    #0 0x in main",
        ] {
            assert!(frame(line, &resolver).is_none(), "{line}");
        }
        // A line number too large to be one is left in the text, not guessed.
        let odd = parsed("    #0 0x1 in main a.c:99999999999999999999");
        assert_eq!((odd.file, odd.line), (None, None));
    }

    #[test]
    fn hostile_and_truncated_text_is_bounded_and_never_becomes_a_finding_by_accident() {
        // A program imitating a summary, with frames, but no error line.
        let imitation = "    #0 0x1 in main a.c:1\nSUMMARY: AddressSanitizer: heap-buffer-overflow a.c:1 in main\n";
        assert!(parse_in(imitation, "/s", &["a.c"]).is_empty());
        assert!(has_fragment(imitation));

        // A real report cut off anywhere before its summary yields nothing.
        let full = fixture!("linux-clang-18/use-after-free");
        let summary_at = full.find("SUMMARY:").unwrap();
        // The runtime's `==<pid>==` prefix is enough to know it spoke.
        let marker_end = full.find("==ERROR").unwrap() + 2;
        for cut in [
            0,
            1,
            marker_end - 1,
            marker_end,
            200,
            summary_at / 2,
            summary_at,
            summary_at + 8,
        ] {
            let cut = (0..=cut)
                .rev()
                .find(|at| full.is_char_boundary(*at))
                .unwrap();
            let partial = &full[..cut];
            assert!(
                parse_in(partial, "/fixture/evidence staging/project", &["faults.c"]).is_empty()
            );
            assert_eq!(has_fragment(partial), cut >= marker_end, "cut at {cut}");
        }

        // Ten thousand frames: the stack is capped and the rest are skipped.
        let mut deep =
            String::from("==1==ERROR: AddressSanitizer: stack-overflow on address 0x1\n");
        for index in 0..10_000 {
            deep.push_str(&format!("    #{index} 0x1 in recurse a.c:3\n"));
        }
        deep.push_str("\nSUMMARY: AddressSanitizer: stack-overflow a.c:3 in recurse\n");
        let finding = &parse_in(&deep, "/s", &["a.c"])[0];
        assert_eq!(finding.stack.len(), STACK_FRAMES);
        assert_eq!(finding.stack.last().unwrap().index, STACK_FRAMES as u32 - 1);

        // Very long lines are clipped, including one holding a multi-byte character at the cut.
        let long = format!(
            "==1==ERROR: AddressSanitizer: heap-use-after-free {filler}\n    #0 0x1 in {name} a.c:1\n{pad}é{tail}\n\nSUMMARY: AddressSanitizer: heap-use-after-free {filler}\n",
            filler = "x".repeat(1_000_000),
            name = "f".repeat(100_000),
            pad = "p".repeat(LINE_BYTES - 1),
            tail = "t".repeat(10_000),
        );
        let finding = &parse_in(&long, "/s", &["a.c"])[0];
        assert_eq!(finding.kind, "heap-use-after-free");
        assert!(finding.summary.len() <= 2048);
        assert!(finding.description.as_ref().unwrap().len() <= 512);
        assert!(finding.stack[0].function.as_ref().unwrap().len() <= 512);
        // A marker hidden beyond the clip is not parsed, but is still a fragment.
        let hidden = format!(
            "{}==1==ERROR: AddressSanitizer: x\nSUMMARY: AddressSanitizer: x\n",
            " ".repeat(LINE_BYTES)
        );
        assert!(parse_in(&hidden, "/s", &[]).is_empty());
        assert!(has_fragment(&hidden));

        // Many reports and many related stacks are capped.
        let many = "==1==ERROR: AddressSanitizer: a\nfreed by thread T0 here:\n    #0 0x1 in f a.c:1\n\nSUMMARY: AddressSanitizer: a\n".repeat(100);
        assert_eq!(parse_in(&many, "/s", &["a.c"]).len(), FINDINGS);
        let stacks = format!(
            "==1==ERROR: AddressSanitizer: a\n{}SUMMARY: AddressSanitizer: a\n",
            "freed by thread T0 here:\n    #0 0x1 in f a.c:1\n\n".repeat(50)
        );
        assert_eq!(
            parse_in(&stacks, "/s", &["a.c"])[0].related.len(),
            RELATED_STACKS
        );

        // An interrupted report followed by a complete one: only the complete one counts.
        let restarted = "==1==ERROR: AddressSanitizer: heap-use-after-free\n    #0 0x1 in first a.c:1\n==1==ERROR: AddressSanitizer: double-free\n    #0 0x1 in second a.c:2\n\nSUMMARY: AddressSanitizer: double-free a.c:2 in second\n";
        let findings = parse_in(restarted, "/s", &["a.c"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(functions(&findings[0].stack), ["second"]);
        // Frames outside a report, carriage returns and empty input are harmless.
        assert!(parse_in("    #0 0x1 in main a.c:1\r\n\r\n", "/s", &["a.c"]).is_empty());
        assert!(parse_in("", "/s", &[]).is_empty());
    }

    #[test]
    fn fingerprint_follows_its_published_format() {
        let frame = |function: Option<&str>, in_project: bool| Frame {
            index: 0,
            function: function.map(String::from),
            file: None,
            line: None,
            column: None,
            in_project,
        };
        let expect = |parts: &[&str]| -> String {
            Sha256::digest(parts.join("\0"))[..16]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        };
        let stack = [
            frame(Some("free"), false),
            frame(Some("release"), true),
            frame(None, true),
            frame(Some("worker"), true),
            frame(Some("main"), true),
            frame(Some("start"), false),
        ];
        // Top three named project frames; the runtime's frames are skipped.
        assert_eq!(
            fingerprint("AddressSanitizer", "double-free", &stack),
            expect(&[
                "boundscope.finding.v1",
                "AddressSanitizer",
                "double-free",
                "release",
                "worker",
                "main"
            ])
        );
        // No project frame: the top three named frames overall.
        let foreign = [
            frame(Some("free"), false),
            frame(None, false),
            frame(Some("start"), false),
        ];
        assert_eq!(
            fingerprint("AddressSanitizer", "double-free", &foreign),
            expect(&[
                "boundscope.finding.v1",
                "AddressSanitizer",
                "double-free",
                "free",
                "start"
            ])
        );
        // No frames at all: sanitizer and kind only.
        assert_eq!(
            fingerprint("UndefinedBehaviorSanitizer", "signed-integer-overflow", &[]),
            expect(&[
                "boundscope.finding.v1",
                "UndefinedBehaviorSanitizer",
                "signed-integer-overflow",
                ""
            ])
        );
        let id = fingerprint("AddressSanitizer", "double-free", &stack);
        assert_eq!(id.len(), 32);
        assert!(
            id.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        );
        assert_ne!(
            id,
            fingerprint("AddressSanitizer", "heap-use-after-free", &stack)
        );
    }
}
