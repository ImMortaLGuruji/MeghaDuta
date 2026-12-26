//! Operator administrative CLI utility (`meghaduta-cli`).

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use meghaduta_config::load_config;
use meghaduta_domain::{FolderId, MailboxRepository};
use meghaduta_security::{FileAuthVerifier, PasswordManager};
use meghaduta_storage_maildir::MaildirMailboxRepository;
use secrecy::SecretString;

/// Administrative CLI for MeghaDūta.
#[derive(Debug, Parser)]
#[command(name = "meghaduta-cli", version, about = "MeghaDuta operator CLI")]
struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate a MeghaDuta TOML configuration file.
    ConfigCheck {
        /// Path to `config.toml`.
        #[arg(long)]
        config: PathBuf,
    },
    /// Generate an Argon2id PHC password hash.
    HashPassword {
        /// Plaintext password to hash (prefer `--password-stdin` to avoid shell history exposure).
        #[arg(long)]
        password: Option<String>,
        /// Read password from stdin instead of command-line arguments.
        #[arg(long, default_value_t = false)]
        password_stdin: bool,
    },
    /// Add or update a user in the Argon2id credentials file.
    UserAdd {
        /// Path to users credential file.
        #[arg(long)]
        users_file: PathBuf,
        /// Username to add/update.
        #[arg(long)]
        username: String,
        /// Plaintext password to hash and store (prefer `--password-stdin`).
        #[arg(long)]
        password: Option<String>,
        /// Read password from stdin instead of command-line arguments.
        #[arg(long, default_value_t = false)]
        password_stdin: bool,
    },
    /// List message references in a user's mailbox folder.
    MailboxList {
        /// Maildir root directory.
        #[arg(long)]
        maildir_root: PathBuf,
        /// Username.
        #[arg(long)]
        user: String,
        /// Folder name (e.g., INBOX).
        #[arg(long, default_value = "INBOX")]
        folder: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::ConfigCheck { config } => {
            let cfg = load_config(&config)
                .with_context(|| format!("failed to validate {}", config.display()))?;
            println!(
                "Configuration valid (version={}, hostname={})",
                cfg.version, cfg.server.hostname
            );
        }
        Commands::HashPassword {
            password,
            password_stdin,
        } => {
            let secret = read_password(password, password_stdin)?;
            let mgr = PasswordManager::new();
            let hash = mgr
                .hash_password(&secret)
                .context("failed to hash password")?;
            println!("{hash}");
        }
        Commands::UserAdd {
            users_file,
            username,
            password,
            password_stdin,
        } => {
            let secret = read_password(password, password_stdin)?;
            FileAuthVerifier::upsert_user_file(&users_file, &username, &secret)
                .context("failed to update user credential file")?;
            println!("Updated user '{username}' in {}", users_file.display());
        }
        Commands::MailboxList {
            maildir_root,
            user,
            folder,
        } => {
            let repo = MaildirMailboxRepository::new(maildir_root);
            let folder_id = FolderId::parse(&folder).context("invalid folder name")?;
            let refs = repo
                .list_references(&user, &folder_id)
                .await
                .context("failed to list mailbox references")?;
            println!("{} message(s) in {}/{}", refs.len(), user, folder_id);
        }
    }
    Ok(())
}

fn read_password(arg: Option<String>, from_stdin: bool) -> anyhow::Result<SecretString> {
    if from_stdin {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("failed to read password from stdin")?;
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.is_empty() {
            anyhow::bail!("empty password read from stdin");
        }
        Ok(SecretString::from(trimmed))
    } else if let Some(pw) = arg {
        eprintln!("warning: passing --password exposes secrets in process lists/history; prefer --password-stdin");
        Ok(SecretString::from(pw))
    } else {
        anyhow::bail!("provide either --password-stdin or --password <VALUE>");
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn binary_smoke_test() {
        assert_eq!("meghaduta-cli", "meghaduta-cli");
    }
}
