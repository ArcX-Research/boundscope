//! A CLI operator can sign an already checked v2 report. No key is
//! configured on the server and no caller supplies the bytes to sign.
use crate::{
    Result,
    checks::Evidence,
    config::relative_path,
    digest,
    files::{Directory, read_file, rename_new},
    report::{Report, Saved, Store, write_private},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::{
    Signature, Signer, SigningKey, VerifyingKey,
    pkcs8::{
        DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey,
        spki::der::pem::LineEnding,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::{File, Permissions},
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};
use zeroize::Zeroizing;

const KEY_BYTES: usize = 4096;
const ENVELOPE_BYTES: usize = 8 * 1024 * 1024;
const TYPE: &str = "application/vnd.in-toto+json";
const PREDICATE: &str = "https://github.com/ArcX-Research/boundscope/spec/memory-check/v1";

fn key_id(key: &VerifyingKey) -> Result<String> {
    let der = key.to_public_key_der().map_err(|_| "public_key_invalid")?;
    Ok(digest(der.as_bytes()))
}

/// Stage both files together. Publish the directory only once both are
/// complete and refuse to replace any existing destination.
pub fn keygen(out: &Path) -> Result<Value> {
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Use the reader's path policy before producing either key. The parent
    // is selected by the operator and must stay under their control.
    let parent_dir = key_parent(out).map_err(|_| "key_directory_invalid")?;
    let staging = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(|_| "key_directory_unavailable")?;
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| "randomness_unavailable")?;
    let key = SigningKey::from_bytes(&seed);
    let public = key.verifying_key();
    let id = key_id(&public)?;
    let private_pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|_| "key_encoding_failed")?;
    let public_pem = public
        .to_public_key_pem(LineEnding::LF)
        .map_err(|_| "key_encoding_failed")?;
    for (name, bytes) in [
        ("private.pem", private_pem.as_bytes()),
        ("public.pem", public_pem.as_bytes()),
    ] {
        write_private(&staging.path().join(name), bytes).map_err(|_| "key_write_failed")?;
    }
    Directory::open(staging.path())
        .and_then(|dir| dir.sync())
        .map_err(|_| "key_directory_sync_failed")?;
    rename_new(staging.path(), out).map_err(|_| "key_directory_not_published")?;
    // The old path no longer belongs to this operation.
    let _ = staging.keep();
    parent_dir
        .sync()
        .map_err(|_| "keys_published_parent_sync_failed")?;
    Ok(json!({"keyid":id,"algorithm":"Ed25519"}))
}

fn anchored(path: &Path) -> Result<(Directory, &Path)> {
    let (root, relative) = match path.strip_prefix("/") {
        Ok(relative) => (Path::new("/"), relative),
        Err(_) => (Path::new("."), path.strip_prefix(".").unwrap_or(path)),
    };
    relative_path(relative)?;
    Ok((Directory::open(root)?, relative))
}

fn key_parent(out: &Path) -> Result<Directory> {
    let (root, relative) = anchored(out)?;
    // private.pem is the longer of the two names.
    relative_path(&relative.join("private.pem"))?;
    match relative.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => root.directory(dir),
        None => Ok(root),
    }
}

fn open(path: &Path) -> Result<File> {
    let (root, relative) = anchored(path)?;
    root.open_file(relative)
}

fn private_key(path: &Path) -> Result<SigningKey> {
    let file = open(path).map_err(|_| "private_key_unavailable")?;
    let meta = file.metadata().map_err(|_| "private_key_unavailable")?;
    // SAFETY: geteuid has no arguments and returns a value, owning no resource.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err("private_key_permissions".into());
    }
    if !meta.is_file() || meta.len() > KEY_BYTES as u64 {
        return Err("private_key_invalid".into());
    }
    // Avoid reallocations and wipe even a partial read on error.
    let mut pem = Zeroizing::new(Vec::with_capacity(KEY_BYTES + 1));
    file.take((KEY_BYTES + 1) as u64)
        .read_to_end(&mut pem)
        .map_err(|_| "private_key_unavailable")?;
    if pem.len() > KEY_BYTES {
        return Err("private_key_invalid".into());
    }
    let pem = std::str::from_utf8(&pem).map_err(|_| "private_key_invalid")?;
    SigningKey::from_pkcs8_pem(pem).map_err(|_| "private_key_invalid".into())
}

fn public_key(path: &Path) -> Result<VerifyingKey> {
    let raw = open(path)
        .and_then(|file| read_file(file, KEY_BYTES))
        .map_err(|_| "public_key_unavailable")?;
    let pem = std::str::from_utf8(&raw).map_err(|_| "public_key_invalid")?;
    VerifyingKey::from_public_key_pem(pem).map_err(|_| "public_key_invalid".into())
}

fn checked(store: &Store, id: &str) -> Result<(Box<Report>, String)> {
    match super::checked(store, id)? {
        (Saved::V2(report), pin) => Ok((report, pin)),
        _ => Err("attestation_requires_v2".into()),
    }
}

/// Describe the evidence without copying compiler paths, source, inputs,
/// arguments or logs. The report digest binds all the original metadata.
fn statement(report: &Report, pin: &str) -> Result<Vec<u8>> {
    let Evidence::Cases(evidence) = &report.evidence else {
        return Err("attestation_requires_cases".into());
    };
    let mut subjects = vec![json!({"name":"report.json","digest":{"sha256":pin}})];
    subjects.extend(report.files.iter().map(|file| {
        json!({
            "name":file.path, "digest":{"sha256":file.sha256}
        })
    }));
    let profiles: Vec<_> = evidence
        .profiles
        .iter()
        .map(|run| {
            json!({
                "profile":run.profile, "status":run.status,
                "controls":run.controls.as_ref().map(|control| control.status),
                "cases_planned":report.definition.target.cases.len(), "cases_executed":run.cases.len(),
            })
        })
        .collect();
    let toolchain = &report.definition.toolchain;
    let compiler = &toolchain.compiler;
    let tools: Vec<_> = toolchain
        .tools
        .iter()
        .map(|(name, tool)| {
            json!({
                "name":name, "sha256":tool.sha256
            })
        })
        .collect();
    let value = json!({
        "_type":"https://in-toto.io/Statement/v1", "subject":subjects,
        "predicateType":PREDICATE,
        "predicate":{
            "report_id":report.id,"definition_sha256":report.definition_sha256,
            "baseline_report_id":report.comparison.as_ref().map(|c| &c.baseline_report_id),
            "target":report.definition.target.id,"outcome":report.outcome,"execution":report.execution,
            "compiler":{"sha256":compiler.sha256,"driver_sha256":compiler.resolved_sha256,
                "target":compiler.target},
            "tools":tools, "profiles":profiles, "isolation":report.isolation,
            "limitations":report.limitations
        }
    });
    serde_json::to_vec(&value).map_err(|_| "statement_encoding_failed".into())
}

// DSSE v1 pre-authentication encoding. Lengths count bytes in the original
// payload, before base64. The key identifier is never a source of trust.
fn pae(body: &[u8]) -> Vec<u8> {
    let mut message = format!("DSSEv1 {} {TYPE} {} ", TYPE.len(), body.len()).into_bytes();
    message.extend_from_slice(body);
    message
}

pub fn sign(store: &Store, id: &str, path: &Path) -> Result<Value> {
    let (report, pin) = checked(store, id)?;
    let body = statement(&report, &pin)?;
    let key = private_key(path)?;
    let id = key_id(&key.verifying_key())?;
    let signature = key.sign(&pae(&body));
    let envelope = json!({"payloadType":TYPE,"payload":BASE64.encode(body),
        "signatures":[{"keyid":id,"sig":BASE64.encode(signature.to_bytes())}]});
    // The CLI may indent the document and add a trailing newline.
    if serde_json::to_vec_pretty(&envelope)
        .map_err(|_| "envelope_invalid")?
        .len()
        >= ENVELOPE_BYTES
    {
        return Err("attestation_too_large".into());
    }
    Ok(envelope)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    #[serde(rename = "payloadType")]
    payload_type: String,
    payload: String,
    signatures: [Entry; 1],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    sig: String,
    keyid: String,
}

fn parse_envelope(raw: &[u8]) -> Result<Envelope> {
    // Limit the shape before materializing any JSON tree. The struct
    // deserializer also accepts positional arrays, which aren't DSSE.
    let envelope = serde_json::from_slice(raw).map_err(|_| "envelope_invalid")?;
    let value: Value = serde_json::from_slice(raw).map_err(|_| "envelope_invalid")?;
    if !value["signatures"][0].is_object() {
        return Err("envelope_invalid".into());
    }
    Ok(envelope)
}

/// Verify only this producer's v1 statements, against a caller-selected
/// report and an independent key. No data in the envelope selects a path.
pub fn verify(store: &Store, id: &str, envelope: &Path, trusted: &Path) -> Result<Value> {
    let key = public_key(trusted)?;
    let raw = open(envelope)
        .and_then(|file| read_file(file, ENVELOPE_BYTES))
        .map_err(|_| "envelope_unavailable")?;
    let parsed = parse_envelope(&raw)?;
    let [entry] = parsed.signatures;
    if parsed.payload_type != TYPE {
        return Err("payload_type_invalid".into());
    }
    let body = BASE64
        .decode(parsed.payload)
        .map_err(|_| "payload_invalid")?;
    let bytes = BASE64.decode(entry.sig).map_err(|_| "signature_invalid")?;
    let signature = Signature::from_slice(&bytes).map_err(|_| "signature_invalid")?;
    key.verify_strict(&pae(&body), &signature)
        .map_err(|_| "signature_invalid")?;
    let keyid = key_id(&key)?;
    if entry.keyid != keyid {
        return Err("key_identifier_mismatch".into());
    }
    let (report, pin) = checked(store, id)?;
    // Compare the entire signed statement with the exact producer encoding.
    // Do not parse or normalize signed JSON before checking its signature.
    if statement(&report, &pin)? != body {
        return Err("statement_mismatch".into());
    }
    Ok(json!({"id":id,"report_sha256":pin,"integrity":"consistent",
        "signature":"verified","keyid":keyid,"outcome":report.outcome,
        "execution":report.execution,"files_checked":report.files.len()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelopes_are_closed_objects_with_one_signature() {
        for raw in [
            r#"["t","p",[{"sig":"s","keyid":"k"}]]"#,
            r#"{"payloadType":"t","payload":"p","signatures":[["s","k"]]}"#,
            r#"{"payloadType":"t","payload":"p","signatures":[{"sig":"s","keyid":"k","sig":"s"}]}"#,
            r#"{"payloadType":"t","payload":"p","signatures":[{"sig":"s","keyid":"k"}],"extra":null}"#,
            r#"{"payloadType":"t","payload":"p","signatures":[{"sig":"s","keyid":"k"},{"sig":"s","keyid":"k"}]}"#,
        ] {
            assert!(parse_envelope(raw.as_bytes()).is_err());
        }
    }
}
