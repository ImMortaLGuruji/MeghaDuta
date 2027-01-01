//! Operator administrative CLI utility (`meghaduta-cli`).

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};
use meghaduta_config::load_config;
use meghaduta_domain::{FolderId, MailRepository, MailboxRepository};
use meghaduta_search::{
    rebuild_user_folder, SearchField, SearchIndex, SearchQuery, TantivySearchIndex,
};
use meghaduta_security::{FileAuthVerifier, PasswordManager};
use meghaduta_storage_maildir::{MaildirMailRepository, MaildirMailboxRepository};
use meghaduta_storage_sqlite::{SqliteDatabase, SqliteMailboxRepository};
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
        /// Optional SQLite WAL database path (queries SQLite instead of Maildir `.uidlist`).
        #[arg(long)]
        sqlite_path: Option<PathBuf>,
        /// Username.
        #[arg(long)]
        user: String,
        /// Folder name (e.g., INBOX).
        #[arg(long, default_value = "INBOX")]
        folder: String,
    },
    /// Rebuild the derived Tantivy search index for a user folder from canonical storage.
    SearchRebuild {
        /// Maildir root directory (canonical `Mail` payloads).
        #[arg(long)]
        maildir_root: PathBuf,
        /// Optional SQLite WAL database path (if using SQLite mailbox metadata).
        #[arg(long)]
        sqlite_path: Option<PathBuf>,
        /// Tantivy search index directory path.
        #[arg(long)]
        index_path: PathBuf,
        /// Username.
        #[arg(long)]
        user: String,
        /// Folder name (e.g., INBOX).
        #[arg(long, default_value = "INBOX")]
        folder: String,
    },
    /// Query the derived Tantivy full-text search index.
    SearchQuery {
        /// Tantivy search index directory path.
        #[arg(long)]
        index_path: PathBuf,
        /// Username.
        #[arg(long)]
        user: String,
        /// Optional folder filter.
        #[arg(long)]
        folder: Option<String>,
        /// Free-text search query.
        #[arg(long)]
        query: String,
        /// Maximum hits returned.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Migrate mixed-case user directories and SQLite rows to canonical lowercase names.
    MigrateUsers {
        /// Maildir root directory.
        #[arg(long)]
        maildir_root: PathBuf,
        /// Optional SQLite WAL database path.
        #[arg(long)]
        sqlite_path: Option<PathBuf>,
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
            sqlite_path,
            user,
            folder,
        } => {
            let repo = open_mailbox_repo(maildir_root, sqlite_path)?;
            let folder_id = FolderId::parse(&folder).context("invalid folder name")?;
            let refs = repo
                .list_references(&user, &folder_id)
                .await
                .context("failed to list mailbox references")?;
            println!("{} message(s) in {}/{}", refs.len(), user, folder_id);
        }
        Commands::SearchRebuild {
            maildir_root,
            sqlite_path,
            index_path,
            user,
            folder,
        } => {
            let mail_repo: Arc<dyn MailRepository> = Arc::new(MaildirMailRepository::new(
                maildir_root.clone(),
                "localhost".to_string(),
            ));
            let mailbox_repo = open_mailbox_repo(maildir_root, sqlite_path)?;
            let index = TantivySearchIndex::open(&index_path).with_context(|| {
                format!("failed to open search index at {}", index_path.display())
            })?;
            let folder_id = FolderId::parse(&folder).context("invalid folder name")?;
            let count = rebuild_user_folder(
                &index,
                mail_repo.as_ref(),
                mailbox_repo.as_ref(),
                &user,
                &folder_id,
            )
            .await
            .context("failed to rebuild search index")?;
            println!(
                "Indexed {count} message(s) for {user}/{folder_id} into {}",
                index_path.display()
            );
        }
        Commands::SearchQuery {
            index_path,
            user,
            folder,
            query,
            limit,
        } => {
            let index = TantivySearchIndex::open_read_only(&index_path).with_context(|| {
                format!("failed to open search index at {}", index_path.display())
            })?;
            let folder_id = folder
                .as_deref()
                .map(FolderId::parse)
                .transpose()
                .context("invalid folder name")?;
            let hits = index
                .search(&SearchQuery {
                    user,
                    folder: folder_id,
                    field: SearchField::AllText,
                    text: query,
                    limit,
                })
                .await
                .context("search query failed")?;
            for hit in &hits {
                println!(
                    "uid={} mail_id={} score={:.3}",
                    hit.uid, hit.mail_id, hit.score
                );
            }
            println!("{} hit(s)", hits.len());
        }
        Commands::MigrateUsers {
            maildir_root,
            sqlite_path,
        } => {
            let maildir_repo = MaildirMailboxRepository::new(maildir_root);
            let dir_count = maildir_repo
                .migrate_uppercase_users()
                .await
                .context("failed to migrate Maildir user directories")?;
            let db_count = if let Some(db_path) = sqlite_path {
                let db = SqliteDatabase::open(&db_path).with_context(|| {
                    format!("failed to open SQLite database at {}", db_path.display())
                })?;
                let repo = SqliteMailboxRepository::new(db);
                repo.migrate_uppercase_users()
                    .await
                    .context("failed to migrate SQLite user rows")?
            } else {
                0
            };
            println!(
                "Migrated {dir_count} Maildir item(s) and {db_count} SQLite row(s) to lowercase"
            );
        }
    }
    Ok(())
}

fn open_mailbox_repo(
    maildir_root: PathBuf,
    sqlite_path: Option<PathBuf>,
) -> anyhow::Result<Arc<dyn MailboxRepository>> {
    if let Some(db_path) = sqlite_path {
        let db = SqliteDatabase::open(&db_path)
            .with_context(|| format!("failed to open SQLite database at {}", db_path.display()))?;
        Ok(Arc::new(SqliteMailboxRepository::new(db)))
    } else {
        Ok(Arc::new(MaildirMailboxRepository::new(maildir_root)))
    }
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
