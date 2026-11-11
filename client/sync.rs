use anyhow::{Context, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use hex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use crate::config::ClientConfig;

/// Per-group server directives included in the manifest.
/// New optional fields may be added in future; all use `#[serde(default)]`.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct GroupDirectives {
    #[serde(default)]
    pub force_sync_token: Option<String>,
}

impl GroupDirectives {
    pub fn force_sync_token(&self) -> Option<&str> {
        self.force_sync_token.as_deref()
    }
}

/// Top-level directives map included in the manifest, keyed by group name.
/// Uses `BTreeMap` for deterministic serialization order (matches server).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ManifestDirectives(pub BTreeMap<String, GroupDirectives>);

impl ManifestDirectives {
    pub fn get(&self, group: &str) -> Option<&GroupDirectives> {
        self.0.get(group)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &GroupDirectives)> {
        self.0.iter()
    }
}

/// Manifest response from server
#[derive(Debug, Deserialize)]
pub struct ManifestResponse {
    pub version: u32,
    pub timestamp: i64,
    pub files: Vec<ManifestFileEntry>,
    /// Per-group directives. Defaults to empty map for v1 server compatibility.
    #[serde(default)]
    pub directives: ManifestDirectives,
    /// Binary assets available for this client. Empty for v1/v2 servers.
    #[serde(default)]
    pub binaries: Vec<ManifestBinaryEntry>,
    pub signature: String,
}

/// A named binary asset entry in the manifest.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ManifestBinaryEntry {
    pub name: String,
    /// Virtual download path: `__binary__/<name>`
    pub path: String,
    pub content_hash: String,
    pub size: u64,
    #[serde(default)]
    pub modified_at: i64,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ManifestFileEntry {
    pub path: String,
    pub content_hash: String,
    pub size: u64,
    pub group: String,
    /// File modification timestamp (Unix seconds)
    #[serde(default)]
    pub modified_at: i64,
}

/// Tracked metadata for a synced file
#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct FileMetadata {
    /// Content hash from server (for verification)
    pub content_hash: String,
    /// Modification timestamp from server (Unix seconds)
    pub modified_at: i64,
}

/// Chunk manifest returned by /chunks endpoint
#[derive(Debug, Deserialize, Clone)]
pub struct ChunkManifestResponse {
    pub chunk_count: u64,
    #[allow(dead_code)]
    pub chunk_size: usize,
    pub ephemeral_public_key: String,
    pub file_nonce: String,
    pub content_hash: String,
    pub signature: String,
    pub timestamp: i64,
}

/// Progress tracking for a resumable download
#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct ChunkProgress {
    pub chunk_count: u64,
    /// Sorted list of verified chunk indices
    pub verified_chunks: Vec<u64>,
    /// Ephemeral public key hex — used to detect server re-encryption
    pub ephemeral_public_key: String,
    pub file_nonce: String,
}

/// Persistent state for tracking downloaded files
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct SyncState {
    /// Legacy: Map of file path -> content hash (for backward compatibility)
    #[serde(default)]
    pub file_hashes: HashMap<String, String>,
    /// Map of file path -> file metadata (modification time + hash)
    #[serde(default)]
    pub file_metadata: HashMap<String, FileMetadata>,
    /// In-progress chunked downloads
    #[serde(default)]
    pub chunk_progress: HashMap<String, ChunkProgress>,
    /// Last successful sync timestamp
    pub last_sync: Option<i64>,
    /// Last seen force-sync token per group. If the server's token differs,
    /// all files in that group are re-downloaded unconditionally.
    #[serde(default)]
    pub force_sync_tokens: HashMap<String, String>,
}

impl SyncState {
    pub fn force_sync_token_for(&self, group: &str) -> Option<&str> {
        self.force_sync_tokens.get(group).map(|s| s.as_str())
    }
}

impl SyncState {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        if path.exists() {
            let content = std::fs::read_to_string(path)?;
            Ok(serde_json::from_str(&content)?)
        } else {
            Ok(Self::default())
        }
    }

    pub fn save(&self, path: &std::path::Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }
}

/// HTTP client with Ed25519 authentication
pub struct TdsClient {
    client: Client,
    server_url: String,
    client_id: String,
    signing_key: encryption::SigningKey,
    server_verify_key: encryption::VerifyingKey,
    x25519_identity: encryption::X25519Identity,
}

impl TdsClient {
    pub fn new(
        server_url: String,
        client_id: String,
        signing_key: encryption::SigningKey,
        server_verify_key: encryption::VerifyingKey,
        x25519_identity: encryption::X25519Identity,
    ) -> anyhow::Result<Self> {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(300))
            .build()?;

        Ok(Self {
            client,
            server_url,
            client_id,
            signing_key,
            server_verify_key,
            x25519_identity,
        })
    }

    /// Generate authentication headers for a request
    fn auth_headers(&self) -> anyhow::Result<Vec<(String, String)>> {
        let timestamp = chrono::Utc::now().timestamp_millis();
        let nonce = BASE64.encode(rand::random::<[u8; 16]>());

        // The server verifies against the X-Timestamp value, so the signature
        // must be bound to that same timestamp, not a second clock reading.
        let payload = format!("{}\n{}\n{}", self.client_id, timestamp, nonce);
        let signature = encryption::sign_at(&self.signing_key, payload.as_bytes(), timestamp);

        Ok(vec![
            ("X-Client-Id".to_string(), self.client_id.clone()),
            ("X-Timestamp".to_string(), timestamp.to_string()),
            ("X-Nonce".to_string(), nonce),
            (
                "Authorization".to_string(),
                format!("Age-Auth {}", BASE64.encode(&signature)),
            ),
        ])
    }

    /// Fetch the manifest from the server
    pub async fn fetch_manifest(&self) -> anyhow::Result<ManifestResponse> {
        let url = format!("{}/api/v1/manifest", self.server_url);
        let headers = self.auth_headers()?;

        let mut request = self.client.get(&url);
        for (key, value) in headers {
            request = request.header(&key, &value);
        }

        let response = request.send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow!("Server error {}: {}", status, body));
        }

        let body_bytes = response.bytes().await?;
        let manifest: ManifestResponse =
            serde_json::from_slice(&body_bytes).context("Failed to parse manifest response")?;

        // Re-serialize from the parsed struct to match what the server signed.
        // v3+: sign payload is files_json || directives_json || binaries_json.
        // v2:  sign payload is files_json || directives_json.
        // v1:  sign payload is files_json only (backward compatibility).
        let manifest_data = if manifest.version >= 3 {
            let files_data = serde_json::to_vec(&manifest.files)?;
            let directives_data = serde_json::to_vec(&manifest.directives)?;
            let binaries_data = serde_json::to_vec(&manifest.binaries)?;
            let mut combined =
                Vec::with_capacity(files_data.len() + directives_data.len() + binaries_data.len());
            combined.extend_from_slice(&files_data);
            combined.extend_from_slice(&directives_data);
            combined.extend_from_slice(&binaries_data);
            combined
        } else if manifest.version >= 2 {
            let files_data = serde_json::to_vec(&manifest.files)?;
            let directives_data = serde_json::to_vec(&manifest.directives)?;
            let mut combined = Vec::with_capacity(files_data.len() + directives_data.len());
            combined.extend_from_slice(&files_data);
            combined.extend_from_slice(&directives_data);
            combined
        } else {
            serde_json::to_vec(&manifest.files)?
        };

        let signature = BASE64
            .decode(&manifest.signature)
            .context("Invalid manifest signature encoding")?;

        tracing::trace!(
            "[manifest verify] version={} timestamp={} data_len={} sig={}",
            manifest.version,
            manifest.timestamp,
            manifest_data.len(),
            BASE64.encode(&signature),
        );

        let valid = encryption::verify(
            &self.server_verify_key,
            &manifest_data,
            &signature,
            manifest.timestamp,
        )?;
        if !valid {
            return Err(anyhow!("Invalid manifest signature"));
        }

        Ok(manifest)
    }

    /// Fetch the chunk manifest for a file (for resumable download)
    pub async fn fetch_chunk_manifest(&self, path: &str) -> anyhow::Result<ChunkManifestResponse> {
        let url = format!("{}/api/v1/chunks/{}", self.server_url, path);
        let headers = self.auth_headers()?;

        let mut request = self.client.get(&url);
        for (key, value) in headers {
            request = request.header(&key, &value);
        }

        let response = request.send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow!("Server error {status}: {body}"));
        }

        let manifest: ChunkManifestResponse = response.json().await?;

        // Verify manifest signature over (epk_hex || nonce_hex || chunk_count_be8)
        let mut sign_payload = Vec::new();
        sign_payload.extend_from_slice(manifest.ephemeral_public_key.as_bytes());
        sign_payload.extend_from_slice(manifest.file_nonce.as_bytes());
        sign_payload.extend_from_slice(&manifest.chunk_count.to_be_bytes());

        let sig_bytes = BASE64
            .decode(&manifest.signature)
            .context("Invalid chunk manifest signature encoding")?;
        let valid = encryption::verify(
            &self.server_verify_key,
            &sign_payload,
            &sig_bytes,
            manifest.timestamp,
        )?;
        if !valid {
            return Err(anyhow!("Invalid chunk manifest signature"));
        }

        Ok(manifest)
    }

    /// Download and decrypt a single chunk. Returns the decrypted plaintext bytes.
    #[allow(dead_code)]
    pub async fn download_chunk(
        &self,
        path: &str,
        chunk_index: u64,
        manifest: &ChunkManifestResponse,
    ) -> anyhow::Result<Vec<u8>> {
        let url = format!("{}/api/v1/chunk/{}/{}", self.server_url, chunk_index, path);
        let headers = self.auth_headers()?;

        let mut request = self.client.get(&url);
        for (key, value) in headers {
            request = request.header(&key, &value);
        }

        let response = request.send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow!("Server error {status}: {body}"));
        }

        let ciphertext = response.bytes().await?.to_vec();

        // Build a minimal ChunkedEncrypted with just this one chunk so decrypt_chunk works
        let epk_bytes = hex::decode(&manifest.ephemeral_public_key)
            .context("Invalid ephemeral_public_key hex")?;
        let nonce_bytes = hex::decode(&manifest.file_nonce).context("Invalid file_nonce hex")?;

        let payload = encryption::ChunkedEncrypted {
            ephemeral_public_key: epk_bytes,
            file_nonce: nonce_bytes,
            chunk_count: manifest.chunk_count,
            chunks: {
                // Pad with empty vecs up to chunk_index, then put the ciphertext
                let mut v: Vec<Vec<u8>> = (0..chunk_index).map(|_| vec![]).collect();
                v.push(ciphertext);
                v
            },
        };

        encryption::decrypt_chunk(&self.x25519_identity, &payload, chunk_index as usize)
            .with_context(|| format!("Failed to decrypt chunk {chunk_index}"))
    }

    /// Download a file using chunked resumable transfer.
    /// Writes the decrypted content to `output_path` atomically on completion.
    /// Saves progress to `state` after each verified chunk.
    pub async fn download_file_resumable(
        &self,
        path: &str,
        state: &mut SyncState,
        state_path: &std::path::Path,
        output_path: &std::path::Path,
        file_mode: Option<u32>,
    ) -> anyhow::Result<Vec<u8>> {
        let manifest = self.fetch_chunk_manifest(path).await?;

        // Determine if we can resume or must start fresh
        let progress = state.chunk_progress.get(path).cloned();
        let resume = progress
            .as_ref()
            .map(|p| p.ephemeral_public_key == manifest.ephemeral_public_key)
            .unwrap_or(false);

        let mut verified: Vec<u64> = if resume {
            progress.unwrap().verified_chunks.clone()
        } else {
            Vec::new()
        };

        // Update progress entry with manifest info
        state.chunk_progress.insert(
            path.to_string(),
            ChunkProgress {
                chunk_count: manifest.chunk_count,
                verified_chunks: verified.clone(),
                ephemeral_public_key: manifest.ephemeral_public_key.clone(),
                file_nonce: manifest.file_nonce.clone(),
            },
        );

        let tmp_path = output_path.with_extension("tds-tmp");

        // Pre-allocate the temp file only when starting fresh.
        // On resume the tmp file already contains the previously written chunks — overwriting
        // it would zero out slots we intend to skip, producing a hash mismatch on completion.
        if !resume || !tmp_path.exists() {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            let total_size = manifest.chunk_count as u64 * encryption::CHUNK_SIZE as u64;
            file.set_len(total_size)?;
        }

        // Restrict the temp file before any plaintext lands in it; the final
        // rename keeps the mode.
        if let Some(mode) = file_mode {
            set_mode(&tmp_path, mode)?;
        }

        // Download missing chunks
        let epk_bytes = hex::decode(&manifest.ephemeral_public_key)?;
        let nonce_bytes = hex::decode(&manifest.file_nonce)?;

        // Track total plaintext bytes written so we can truncate precisely at the end.
        // For resumed downloads we don't know the sizes of already-written chunks, so we
        // derive the known portion from (verified_count - 1) * chunk_size + last_chunk_size.
        // We accumulate new_bytes_written for newly downloaded chunks, and combine on finish.
        let mut last_chunk_plaintext_len: Option<usize> = None;

        for chunk_index in 0..manifest.chunk_count {
            if verified.contains(&chunk_index) {
                continue;
            }

            let url = format!("{}/api/v1/chunk/{}/{}", self.server_url, chunk_index, path);
            let headers = self.auth_headers()?;
            let mut request = self.client.get(&url);
            for (key, value) in headers {
                request = request.header(&key, &value);
            }

            let response = request.send().await?;
            if !response.status().is_success() {
                let status = response.status();
                let body = response.text().await.unwrap_or_default();
                return Err(anyhow!(
                    "Server error fetching chunk {chunk_index}: {status} {body}"
                ));
            }

            let ciphertext = response.bytes().await?.to_vec();

            // Decrypt
            let tmp_payload = encryption::ChunkedEncrypted {
                ephemeral_public_key: epk_bytes.clone(),
                file_nonce: nonce_bytes.clone(),
                chunk_count: manifest.chunk_count,
                chunks: {
                    let mut v: Vec<Vec<u8>> = (0..chunk_index).map(|_| vec![]).collect();
                    v.push(ciphertext);
                    v
                },
            };

            let plaintext = encryption::decrypt_chunk(
                &self.x25519_identity,
                &tmp_payload,
                chunk_index as usize,
            )
            .with_context(|| format!("Failed to decrypt chunk {chunk_index}"))?;

            // Track last chunk size to compute exact total length after loop
            if chunk_index == manifest.chunk_count - 1 {
                last_chunk_plaintext_len = Some(plaintext.len());
            }

            use std::io::{Seek, SeekFrom, Write};
            let mut file = std::fs::OpenOptions::new().write(true).open(&tmp_path)?;
            file.seek(SeekFrom::Start(chunk_index * encryption::CHUNK_SIZE as u64))?;
            file.write_all(&plaintext)?;

            // Mark verified and persist state immediately
            verified.push(chunk_index);
            verified.sort_unstable();
            state.chunk_progress.insert(
                path.to_string(),
                ChunkProgress {
                    chunk_count: manifest.chunk_count,
                    verified_chunks: verified.clone(),
                    ephemeral_public_key: manifest.ephemeral_public_key.clone(),
                    file_nonce: manifest.file_nonce.clone(),
                },
            );
            state.save(state_path)?;
        }

        // Compute exact file size: (chunk_count - 1) full chunks + last chunk actual size.
        // last_chunk_plaintext_len is None only when all chunks were already verified (resume),
        // in which case the tmp file already has the correct size from the previous run.
        let exact_size = if let Some(last_len) = last_chunk_plaintext_len {
            (manifest.chunk_count - 1) as u64 * encryption::CHUNK_SIZE as u64 + last_len as u64
        } else {
            // All chunks were pre-verified (pure resume with no new downloads).
            // The tmp file was written correctly in a prior run; read it as-is.
            std::fs::metadata(&tmp_path)?.len()
        };

        // Truncate to exact size (removes pre-allocation padding from the last chunk slot)
        {
            let file = std::fs::OpenOptions::new().write(true).open(&tmp_path)?;
            file.set_len(exact_size)?;
        }

        // Read back and verify hash
        let verified_content = std::fs::read(&tmp_path)?;
        let actual_hash = format!("sha256:{}", hex::encode(Sha256::digest(&verified_content)));
        if actual_hash != manifest.content_hash {
            return Err(anyhow!(
                "Content hash mismatch: expected {}, got {actual_hash}",
                manifest.content_hash
            ));
        }

        // Atomically rename temp to final
        tokio::fs::rename(&tmp_path, output_path).await?;

        // Clean up progress tracking
        state.chunk_progress.remove(path);

        Ok(verified_content)
    }

    /// Download and decrypt a file from the server (single-request, non-resumable)
    #[allow(dead_code)]
    pub async fn download_file(&self, path: &str) -> anyhow::Result<Vec<u8>> {
        let url = format!("{}/api/v1/files/{}", self.server_url, path);
        let headers = self.auth_headers()?;

        let mut request = self.client.get(&url);
        for (key, value) in headers {
            request = request.header(&key, &value);
        }

        let response = request.send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow!("Server error {status}: {body}"));
        }

        let expected_hash = response
            .headers()
            .get("X-Content-Hash")
            .and_then(|v| v.to_str().ok())
            .map(String::from);

        let body = response.bytes().await?;

        let transmission = encryption::TransmissionFile::from_cbor(&body)
            .context("Failed to parse transmission file")?;

        // Verify signature over the body CBOR
        let body_cbor = transmission.body().to_cbor();
        let valid = encryption::verify(
            &self.server_verify_key,
            &body_cbor,
            transmission.signature(),
            transmission.timestamp(),
        )?;
        if !valid {
            return Err(anyhow!("Invalid file signature"));
        }

        let chunked = match transmission.into_body() {
            encryption::Content::ChunkedEncrypted(c) => c,
            _ => return Err(anyhow!("Expected chunked encrypted content")),
        };

        let decrypted = encryption::decrypt(&self.x25519_identity, &chunked)?;
        let plain_bytes = decrypted.into_inner();

        if let Some(expected) = expected_hash {
            let actual_hash = format!("sha256:{}", hex::encode(Sha256::digest(&plain_bytes)));
            if actual_hash != expected {
                return Err(anyhow!(
                    "Hash mismatch: expected {expected}, got {actual_hash}",
                ));
            }
        }

        Ok(plain_bytes)
    }
}

/// Sets a file's permission bits (Unix only; ignored elsewhere).
fn set_mode(path: &std::path::Path, mode: u32) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting mode {mode:o} on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// Determine which files need to be downloaded
pub fn files_to_download(
    manifest: &ManifestResponse,
    state: &SyncState,
    subscribed_groups: &[String],
) -> Vec<ManifestFileEntry> {
    manifest
        .files
        .iter()
        .filter(|file| {
            if !subscribed_groups.contains(&file.group) {
                return false;
            }

            // Force-sync check: if the server has an active token for this group
            // and it differs from the last seen token, re-download unconditionally.
            let server_token = manifest
                .directives
                .get(&file.group)
                .and_then(|d| d.force_sync_token());
            if let Some(token) = server_token {
                if state.force_sync_token_for(&file.group) != Some(token) {
                    return true;
                }
            }

            // Normal hash/mtime change detection.
            match state.file_metadata.get(&file.path) {
                Some(existing) => {
                    existing.modified_at != file.modified_at
                        || existing.content_hash != file.content_hash
                }
                None => match state.file_hashes.get(&file.path) {
                    Some(existing_hash) => existing_hash != &file.content_hash,
                    None => true,
                },
            }
        })
        .cloned()
        .collect()
}

/// Determine the output path for a file
pub fn get_output_path(file: &ManifestFileEntry, config: &ClientConfig) -> Option<PathBuf> {
    let subscription = config.subscriptions.get(&file.group)?;

    // Strip the "group:" prefix from the path — the relative portion after the
    // colon is what drives output structure. If there is no colon (old server),
    // fall back to using the full path string as before.
    let relative = file
        .path
        .split_once(':')
        .map(|(_, r)| r)
        .unwrap_or(&file.path);

    let filename = std::path::Path::new(relative)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| relative.to_string());

    let final_name = subscription
        .rename
        .get(&filename)
        .cloned()
        .unwrap_or(filename);

    let path = if subscription.preserve_structure {
        let parent = std::path::Path::new(relative).parent();
        match parent {
            Some(p) if !p.as_os_str().is_empty() => {
                subscription.output_directory.join(p).join(&final_name)
            }
            _ => subscription.output_directory.join(&final_name),
        }
    } else {
        subscription.output_directory.join(&final_name)
    };

    Some(path)
}

/// Determine which binary assets need to be downloaded
pub fn binaries_to_download(
    manifest: &ManifestResponse,
    state: &SyncState,
    subscribed_names: &[String],
) -> Vec<ManifestBinaryEntry> {
    manifest
        .binaries
        .iter()
        .filter(|binary| {
            if !subscribed_names.contains(&binary.name) {
                return false;
            }
            match state.file_metadata.get(&binary.path) {
                Some(existing) => {
                    existing.modified_at != binary.modified_at
                        || existing.content_hash != binary.content_hash
                }
                None => true,
            }
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: the signature used to be bound to a second clock reading,
    /// so it failed whenever that fell in a later millisecond than the
    /// X-Timestamp header. Verify many headers exactly as the server does.
    #[test]
    fn auth_headers_always_verify_against_their_timestamp() {
        let keys = encryption::generate_keypair();
        let verifying_key = keys.verifying_key.clone();
        let client = TdsClient::new(
            "https://tds.invalid".into(),
            "client-a".into(),
            keys.signing_key.unwrap(),
            verifying_key.clone(),
            keys.x25519_identity.unwrap(),
        )
        .unwrap();

        for _ in 0..500 {
            let headers: HashMap<_, _> = client.auth_headers().unwrap().into_iter().collect();
            let timestamp: i64 = headers["X-Timestamp"].parse().unwrap();
            let payload = format!(
                "{}\n{}\n{}",
                headers["X-Client-Id"], timestamp, headers["X-Nonce"]
            );
            let signature = BASE64
                .decode(headers["Authorization"].strip_prefix("Age-Auth ").unwrap())
                .unwrap();
            assert!(
                encryption::verify(&verifying_key, payload.as_bytes(), &signature, timestamp)
                    .unwrap()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn set_mode_sets_exact_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("tds-mode-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.pem");
        std::fs::write(&path, b"secret").unwrap();
        set_mode(&path, 0o600).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(mode, 0o600);
    }
}
