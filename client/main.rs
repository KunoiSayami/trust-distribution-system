use std::path::PathBuf;

use anyhow::Context;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use clap::{Parser, Subcommand};
use pub_impl::{EnrollPayload, EnrollRequest, EnrollResponse, ParsedToken, init_log};

mod actions;
mod binaries;
mod config;
mod sync;

use config::ClientConfig;
use sync::{SyncState, TdsClient};

#[derive(Parser)]
#[command(name = "tds-client")]
#[command(about = "Trust Distribution System - Client")]
#[command(version = env!("CARGO_PKG_VERSION"))]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Configuration file path
    #[arg(short, long, default_value = "client.toml")]
    config: PathBuf,

    /// Increase log verbosity (use multiple times for more detail)
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the client (poll and sync)
    Run {
        /// Run once and exit (don't poll)
        #[arg(long)]
        once: bool,
    },
    /// Generate client keys
    Keygen {
        /// Output directory for keys
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
    },
    /// Sync now (one-time sync)
    Sync,
    /// Enroll with a server using a token
    Enroll {
        /// Server URL (e.g., https://server:8443)
        #[arg(long)]
        server: String,
        /// Enrollment token from server admin
        #[arg(long)]
        token: String,
        /// Output directory for config and keys
        #[arg(long, default_value = ".")]
        config_dir: PathBuf,
    },
}

async fn run_client(config_path: PathBuf, once: bool) -> anyhow::Result<()> {
    tracing::info!("Loading configuration from {config_path:?}");
    let config = ClientConfig::load(&config_path)?;

    tracing::info!("Loading client keys...");
    let signing_key =
        encryption::async_fn::load_signing_key(&config.client.keys.signing_key_path).await?;
    let x25519_identity =
        encryption::async_fn::load_x25519_identity(&config.client.keys.x25519_identity_path)
            .await?;

    // Parse server verify key
    let server_key_bytes = BASE64
        .decode(&config.client.keys.server_verify_key)
        .context("Invalid server verify key encoding")?;
    let server_key_array: [u8; 32] = server_key_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Server verify key must be 32 bytes"))?;
    let server_verify_key = encryption::VerifyingKey::from_bytes(&server_key_array)?;

    let client = TdsClient::new(
        config.client.server_url.clone(),
        config.client.id.clone(),
        signing_key,
        server_verify_key,
        x25519_identity,
    )?;

    let mut state = SyncState::load(&config.client.state_file).unwrap_or_default();

    let subscribed_groups: Vec<String> = config.subscriptions.keys().cloned().collect();

    if once {
        sync_once(&client, &config, &mut state, &subscribed_groups).await?;
    } else {
        let poll_interval = std::time::Duration::from_secs(config.client.poll_interval);
        tracing::info!(
            "Starting polling loop (interval: {}s)",
            config.client.poll_interval
        );

        loop {
            if let Err(e) = sync_once(&client, &config, &mut state, &subscribed_groups).await {
                tracing::error!("Sync failed: {e:#}");
            }

            tokio::time::sleep(poll_interval).await;
        }
    }

    Ok(())
}

const DOWNLOAD_MAX_ATTEMPTS: u32 = 3;

async fn download_with_retry(
    client: &TdsClient,
    path: &str,
    state: &mut SyncState,
    state_path: &std::path::Path,
    output_path: &std::path::Path,
    file_mode: Option<u32>,
) -> anyhow::Result<Vec<u8>> {
    let mut last_err = anyhow::anyhow!("no attempts made");
    for attempt in 1..=DOWNLOAD_MAX_ATTEMPTS {
        match client
            .download_file_resumable(path, state, state_path, output_path, file_mode)
            .await
        {
            Ok(content) => return Ok(content),
            Err(e) => {
                last_err = e;
                if attempt < DOWNLOAD_MAX_ATTEMPTS {
                    tracing::warn!(
                        "Download attempt {attempt}/{DOWNLOAD_MAX_ATTEMPTS} failed for {path}: {last_err}; retrying…"
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(2u64.pow(attempt - 1))).await;
                }
            }
        }
    }
    Err(last_err)
}

async fn sync_once(
    client: &TdsClient,
    config: &ClientConfig,
    state: &mut SyncState,
    subscribed_groups: &[String],
) -> anyhow::Result<()> {
    //tracing::trace!("Fetching manifest...");
    let manifest = client.fetch_manifest().await?;
    tracing::trace!("Manifest has {} files", manifest.files.len());

    let to_download = sync::files_to_download(&manifest, state, subscribed_groups);

    if to_download.is_empty() {
        tracing::trace!("All files up to date");
        return Ok(());
    }

    tracing::debug!(
        "{} file(s) need updating: {}",
        to_download.len(),
        to_download
            .iter()
            .map(|f| f.path.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );

    let mut downloaded_files = Vec::new();

    for file in &to_download {
        tracing::trace!("Downloading: {}", file.path);

        let output_path = match sync::get_output_path(file, config) {
            Some(p) => p,
            None => {
                tracing::warn!(
                    "No subscription for group {}, skipping {}",
                    file.group,
                    file.path
                );
                continue;
            }
        };

        // Create parent directories
        if let Some(parent) = output_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let result = download_with_retry(
            client,
            &file.path,
            state,
            &config.client.state_file,
            &output_path,
            config
                .subscriptions
                .get(&file.group)
                .and_then(|sub| sub.file_mode),
        )
        .await;

        match result {
            Ok(content) => {
                tracing::trace!("Wrote {} ({} bytes)", output_path.display(), content.len());

                state.file_metadata.insert(
                    file.path.clone(),
                    sync::FileMetadata {
                        content_hash: file.content_hash.clone(),
                        modified_at: file.modified_at,
                    },
                );
                state
                    .file_hashes
                    .insert(file.path.clone(), file.content_hash.clone());
                downloaded_files.push(file.clone());
            }
            Err(e) => {
                tracing::error!("Failed to download {}: {e}", file.path);
            }
        }
    }

    // Download binary assets
    let subscribed_binaries: Vec<String> = config.binaries.keys().cloned().collect();
    let binaries_to_get = sync::binaries_to_download(&manifest, state, &subscribed_binaries);

    for binary_entry in &binaries_to_get {
        let Some(sub) = config.binaries.get(&binary_entry.name) else {
            continue;
        };

        let output_path = &sub.output_path;
        if let Some(parent) = output_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let result = download_with_retry(
            client,
            &binary_entry.path,
            state,
            &config.client.state_file,
            output_path,
            None,
        )
        .await;

        match result {
            Ok(_) => {
                tracing::info!(
                    "Downloaded binary {} to {}",
                    binary_entry.name,
                    output_path.display()
                );
                state.file_metadata.insert(
                    binary_entry.path.clone(),
                    sync::FileMetadata {
                        content_hash: binary_entry.content_hash.clone(),
                        modified_at: binary_entry.modified_at,
                    },
                );
                if let Err(e) = binaries::apply_post_download(sub, output_path) {
                    tracing::error!(
                        "Post-download action failed for binary {}: {e}",
                        binary_entry.name
                    );
                }
            }
            Err(e) => {
                tracing::error!("Failed to download binary {}: {e}", binary_entry.name);
            }
        }
    }

    // Advance stored force-sync tokens for groups where all downloads succeeded.
    // If any file in a group failed, keep the old token so the next poll retries.
    let failed_groups: std::collections::HashSet<&str> = to_download
        .iter()
        .filter(|f| !downloaded_files.iter().any(|d| d.path == f.path))
        .map(|f| f.group.as_str())
        .collect();

    for (group, directives) in manifest.directives.iter() {
        if let Some(token) = directives.force_sync_token() {
            if !failed_groups.contains(group.as_str()) {
                state
                    .force_sync_tokens
                    .insert(group.clone(), token.to_string());
            }
        }
    }

    state.last_sync = Some(chrono::Utc::now().timestamp_millis());
    state.save(&config.client.state_file)?;

    if !downloaded_files.is_empty() {
        //tracing::debug!("Executing post-download actions...");
        if let Err(e) = actions::execute_actions(&downloaded_files, config) {
            tracing::error!("Action execution failed: {e:?}");
        }
    }

    tracing::info!("{} file(s) updated", to_download.len());
    Ok(())
}

async fn generate_keys(output: PathBuf) -> anyhow::Result<()> {
    tracing::info!("Generating client keys in {output:?}");

    tokio::fs::create_dir_all(&output).await?;

    // Generate Ed25519 signing key
    let signing_key = encryption::SigningKey::generate();
    let signing_key_path = output.join("client_signing.key");
    let verifying_key_path = output.join("client_signing.pub");

    encryption::async_fn::write_signing_key(&signing_key_path, &signing_key).await?;
    encryption::async_fn::write_verifying_key(&verifying_key_path, &signing_key.verifying_key())
        .await?;

    tracing::info!("Wrote signing key to {signing_key_path:?}");
    tracing::info!("Wrote verifying key to {verifying_key_path:?}");

    // Generate X25519 identity
    let x25519_identity = encryption::X25519Identity::generate();
    let x25519_identity_path = output.join("client.x25519");

    encryption::async_fn::write_x25519_identity(&x25519_identity_path, &x25519_identity).await?;

    tracing::info!("Wrote X25519 identity to {x25519_identity_path:?}");

    println!("\nClient keys generated successfully!");
    println!("Signing key: {signing_key_path:?}");
    println!("X25519 identity: {x25519_identity_path:?}");
    println!("\n--- Add to server config ---");
    println!(
        "x25519_public_key = \"{}\"",
        x25519_identity.to_recipient().to_string()
    );
    println!(
        "auth_public_key = \"{}\"",
        BASE64.encode(signing_key.verifying_key().to_bytes())
    );

    Ok(())
}

async fn enroll(server: String, token: String, config_dir: PathBuf) -> anyhow::Result<()> {
    println!("Parsing enrollment token...");
    let parsed = ParsedToken::parse(&token)?;

    tokio::fs::create_dir_all(&config_dir).await?;

    println!("Generating keypairs...");

    let signing_key = encryption::SigningKey::generate();
    let signing_key_path = config_dir.join("client_signing.key");
    encryption::async_fn::write_signing_key(&signing_key_path, &signing_key).await?;

    let x25519_identity = encryption::X25519Identity::generate();
    let x25519_identity_path = config_dir.join("client.x25519");
    encryption::async_fn::write_x25519_identity(&x25519_identity_path, &x25519_identity).await?;

    // Prepare enrollment payload
    let payload = EnrollPayload {
        x25519_public_key: x25519_identity.to_recipient().to_string(),
        auth_public_key: BASE64.encode(signing_key.verifying_key().to_bytes()),
    };

    let payload_json = serde_json::to_vec(&payload)?;

    // Encrypt payload with server's X25519 public key
    let server_recipient = encryption::X25519Recipient::from_str(&parsed.server_x25519_recipient)?;
    let encrypted = encryption::encrypt(&server_recipient, payload_json)?;

    // Serialize as CBOR Content for the server to decode
    let encrypted_cbor = encrypted.to_cbor();
    let encrypted_b64 = BASE64.encode(&encrypted_cbor);

    println!("Enrolling with server...");

    let client = reqwest::Client::new();
    let response = client
        .post(format!("{}/api/v1/enroll", server))
        .json(&EnrollRequest {
            token_secret: parsed.secret,
            encrypted_payload: encrypted_b64,
            client_id: None,
            groups: None,
        })
        .send()
        .await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        anyhow::bail!("Enrollment failed: {status} - {body}");
    }

    let enroll_response: EnrollResponse = response.json().await?;

    println!("Enrolled as \"{}\"", enroll_response.client_id);
    println!("Allowed groups: {}", enroll_response.groups.join(", "));

    // Write client config
    let config_path = config_dir.join("client.toml");
    let config_content = format!(
        r#"version = 1

[client]
id = "{}"
server_url = "{server}"
poll_interval = 300
state_file = "{}"

[client.keys]
x25519_identity_path = "{}"
signing_key_path = "{}"
server_verify_key = "{}"

# TODO: Configure your subscriptions
# [subscriptions.groupname]
# output_directory = "/path/to/output"
# preserve_structure = true
#
# [actions.groups.groupname]
# command = "/path/to/script"
# args = []
# on_change_only = true

# TODO: Configure binary assets (if any are assigned to this client)
# [binaries.asset-name]
# output_path = "/usr/local/bin/asset-name"
# make_executable = true
"#,
        enroll_response.client_id,
        config_dir.join("state.json").display(),
        x25519_identity_path.display(),
        signing_key_path.display(),
        parsed.server_verify_key,
    );

    tokio::fs::write(&config_path, config_content).await?;

    println!("Config written to {}", config_path.display());
    println!("Keys written to {}", config_dir.display());
    println!("\nNext steps:");
    println!(
        "1. Edit {} to configure subscriptions",
        config_path.display()
    );
    println!("2. Run: client -c {} run", config_path.display());

    Ok(())
}

async fn async_main(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Some(Commands::Run { once }) => run_client(cli.config, once).await,
        Some(Commands::Keygen { output }) => generate_keys(output).await,
        Some(Commands::Sync) => run_client(cli.config, true).await,
        Some(Commands::Enroll {
            server,
            token,
            config_dir,
        }) => enroll(server, token, config_dir).await,
        None => run_client(cli.config, false).await,
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    init_log(cli.verbose);

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async_main(cli))
}
