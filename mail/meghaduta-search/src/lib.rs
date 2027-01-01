//! Rebuildable, strictly non-authoritative full-text search index projection
//! backed by Tantivy.
//!
//! `meghaduta-search` never acts as the source of truth for mail content or mailbox
//! membership. If the index directory is deleted or corrupted, it can be completely
//! rebuilt from canonical [`MailRepository`] and [`MailboxRepository`] storage via
//! [`rebuild_user_folder`].

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use meghaduta_domain::{DomainError, FolderId, Mail, MailId, MailRepository, MailboxRepository};
use tantivy::collector::TopDocs;
use tantivy::directory::MmapDirectory;
use tantivy::query::{BooleanQuery, Occur, Query, QueryParser, TermQuery};
use tantivy::schema::{Field, IndexRecordOption, Schema, Value, STORED, STRING, TEXT};
use tantivy::{doc, Index, IndexReader, IndexWriter, TantivyDocument, Term};

/// Default writer heap buffer size (15 MB).
const WRITER_MEMORY_BYTES: usize = 15_000_000;

/// Errors returned by search indexing and query operations.
#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    /// Tantivy engine error.
    #[error("tantivy search error: {0}")]
    Tantivy(#[from] tantivy::TantivyError),

    /// Filesystem error opening or creating the index directory.
    #[error("search index io error: {0}")]
    Io(#[from] std::io::Error),

    /// Blocking worker task panicked or was cancelled.
    #[error("search blocking task join error: {0}")]
    Join(String),

    /// Internal writer mutex was poisoned.
    #[error("search writer lock poisoned")]
    LockPoisoned,

    /// Mutating operation attempted on a read-only search index handle.
    #[error("search index is opened read-only")]
    ReadOnly,

    /// Underlying canonical storage error during index rebuild.
    #[error("storage error during search operation: {0}")]
    Domain(#[from] DomainError),
}

/// Target field(s) for a [`SearchQuery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchField {
    /// Match against the `From` header.
    From,
    /// Match against the `To` header.
    To,
    /// Match against the `Subject` header.
    Subject,
    /// Match against the message body text.
    Body,
    /// Match across `From`, `To`, `Subject`, and `Body`.
    AllText,
}

/// Canonical projection document indexed for a single message reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchDocument {
    /// Canonical immutable message identifier.
    pub mail_id: MailId,
    /// Owning mailbox user (case-insensitive).
    pub user: String,
    /// Owning mailbox folder.
    pub folder: FolderId,
    /// Folder-scoped IMAP UID.
    pub uid: u32,
    /// Extracted `From` header value.
    pub from: String,
    /// Extracted `To` header value.
    pub to: String,
    /// Extracted `Subject` header value.
    pub subject: String,
    /// Extracted plain message body text.
    pub body: String,
}

/// Full-text search query scoped to a single user (and optionally one folder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery {
    /// Owning mailbox user.
    pub user: String,
    /// Optional folder filter (`None` searches all indexed folders for `user`).
    pub folder: Option<FolderId>,
    /// Target field(s).
    pub field: SearchField,
    /// User-supplied search query text.
    pub text: String,
    /// Maximum hits returned.
    pub limit: usize,
}

/// Matching message reference returned by [`SearchIndex::search`].
#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    /// Canonical message identifier.
    pub mail_id: MailId,
    /// Folder-scoped IMAP UID recorded when indexed.
    pub uid: u32,
    /// Relevance score computed by the search engine.
    pub score: f32,
}

/// Commit strategy controlling when Tantivy writes segments and reloads readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommitPolicy {
    /// Commit and reload immediately after every write (default; best for deterministic tests).
    #[default]
    Immediate,
    /// Buffer writes in memory and commit when `max_docs` pending mutations accumulate
    /// or when [`TantivySearchIndex::flush`] (or its background timer) fires.
    Batched {
        /// Number of pending documents that triggers an automatic commit.
        max_docs: usize,
        /// Target background flush interval.
        max_interval: Duration,
    },
}

/// Rebuildable derived full-text search index port.
#[async_trait]
pub trait SearchIndex: Send + Sync {
    /// Inserts or replaces `doc` in the index.
    async fn index_document(&self, doc: &SearchDocument) -> Result<(), SearchError>;

    /// Removes the indexed document for `(user, folder, mail_id)`.
    async fn remove_mail(
        &self,
        user: &str,
        folder: &FolderId,
        mail_id: &MailId,
    ) -> Result<(), SearchError>;

    /// Clears all documents from the index.
    async fn clear(&self) -> Result<(), SearchError>;

    /// Flushes any pending batched writes and reloads readers immediately.
    async fn flush(&self) -> Result<(), SearchError> {
        Ok(())
    }

    /// Executes a full-text [`SearchQuery`] scoped to `query.user`.
    async fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, SearchError>;
}

#[derive(Clone, Copy)]
struct SchemaFields {
    doc_key: Field,
    user: Field,
    folder: Field,
    mail_id: Field,
    uid: Field,
    from: Field,
    to: Field,
    subject: Field,
    body: Field,
}

fn build_schema() -> (Schema, SchemaFields) {
    let mut builder = Schema::builder();
    let doc_key = builder.add_text_field("doc_key", STRING | STORED);
    let user = builder.add_text_field("user", STRING);
    let folder = builder.add_text_field("folder", STRING);
    let mail_id = builder.add_text_field("mail_id", STRING | STORED);
    let uid = builder.add_u64_field("uid", STORED);
    let from = builder.add_text_field("from", TEXT);
    let to = builder.add_text_field("to", TEXT);
    let subject = builder.add_text_field("subject", TEXT);
    let body = builder.add_text_field("body", TEXT);
    let schema = builder.build();
    (
        schema,
        SchemaFields {
            doc_key,
            user,
            folder,
            mail_id,
            uid,
            from,
            to,
            subject,
            body,
        },
    )
}

fn make_doc_key(user: &str, folder: &FolderId, mail_id: &MailId) -> String {
    format!(
        "{}\x1f{}\x1f{}",
        user.to_ascii_lowercase(),
        folder.as_str(),
        mail_id
    )
}

/// In-process Tantivy-backed [`SearchIndex`] with optional batched commits.
#[derive(Clone)]
pub struct TantivySearchIndex {
    index: Index,
    reader: IndexReader,
    writer: Option<Arc<Mutex<IndexWriter>>>,
    fields: SchemaFields,
    commit_policy: CommitPolicy,
    pending_docs: Arc<AtomicUsize>,
}

impl std::fmt::Debug for TantivySearchIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TantivySearchIndex")
            .field("commit_policy", &self.commit_policy)
            .finish()
    }
}

impl TantivySearchIndex {
    /// Opens an existing Tantivy index at `path`, or initializes a new one if absent.
    ///
    /// # Errors
    ///
    /// Returns [`SearchError`] if the directory cannot be created or the index fails to open.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SearchError> {
        let index = open_or_create_index(path.as_ref())?;
        let (_, fields) = build_schema();
        Self::from_index(index, fields)
    }

    /// Opens an existing Tantivy index at `path` in read-only mode (no writer lock acquired).
    ///
    /// Safe to call concurrently from reader daemons such as `imapd` or
    /// `meghaduta-cli search-query` while `worker` holds the exclusive `IndexWriter` lock.
    ///
    /// # Errors
    ///
    /// Returns [`SearchError`] if the directory cannot be created or the index fails to open.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, SearchError> {
        let index = open_or_create_index(path.as_ref())?;
        let (_, fields) = build_schema();
        let reader = index.reader()?;
        Ok(Self {
            index,
            reader,
            writer: None,
            fields,
            commit_policy: CommitPolicy::Immediate,
            pending_docs: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Creates an isolated in-memory Tantivy index for deterministic tests.
    ///
    /// # Errors
    ///
    /// Returns [`SearchError`] if initializing the RAM index or writer fails.
    pub fn open_in_memory() -> Result<Self, SearchError> {
        let (schema, fields) = build_schema();
        let index = Index::create_in_ram(schema);
        Self::from_index(index, fields)
    }

    /// Configures the index [`CommitPolicy`] (default: [`CommitPolicy::Immediate`]).
    #[must_use]
    pub const fn with_commit_policy(mut self, policy: CommitPolicy) -> Self {
        self.commit_policy = policy;
        self
    }

    /// Returns the number of buffered mutations awaiting a commit.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending_docs.load(Ordering::Relaxed)
    }

    /// Spawns a background timer task that flushes pending writes whenever
    /// [`CommitPolicy::Batched`] is configured.
    #[must_use]
    pub fn spawn_flush_task(&self) -> Option<tokio::task::JoinHandle<()>> {
        let CommitPolicy::Batched { max_interval, .. } = self.commit_policy else {
            return None;
        };
        let this = self.clone();
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(max_interval.max(Duration::from_millis(100)));
            interval.tick().await;
            loop {
                interval.tick().await;
                if this.pending_count() > 0 {
                    if let Err(err) = this.flush().await {
                        tracing::warn!(error = %err, "periodic Tantivy flush failed");
                    }
                }
            }
        }))
    }

    fn from_index(index: Index, fields: SchemaFields) -> Result<Self, SearchError> {
        let writer = index.writer(WRITER_MEMORY_BYTES)?;
        let reader = index.reader()?;
        Ok(Self {
            index,
            reader,
            writer: Some(Arc::new(Mutex::new(writer))),
            fields,
            commit_policy: CommitPolicy::Immediate,
            pending_docs: Arc::new(AtomicUsize::new(0)),
        })
    }
}

fn open_or_create_index(dir_path: &Path) -> Result<Index, SearchError> {
    std::fs::create_dir_all(dir_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir_path, std::fs::Permissions::from_mode(0o700));
    }
    let (schema, _) = build_schema();
    let mmap_dir = MmapDirectory::open(dir_path).map_err(tantivy::TantivyError::from)?;
    if Index::exists(&mmap_dir).map_err(tantivy::TantivyError::from)? {
        return Ok(Index::open(mmap_dir)?);
    }
    match Index::create(mmap_dir.clone(), schema, tantivy::IndexSettings::default()) {
        Ok(index) => Ok(index),
        Err(_) if Index::exists(&mmap_dir).map_err(tantivy::TantivyError::from)? => {
            Ok(Index::open(mmap_dir)?)
        }
        Err(err) => Err(SearchError::Tantivy(err)),
    }
}

#[async_trait]
impl SearchIndex for TantivySearchIndex {
    async fn index_document(&self, document: &SearchDocument) -> Result<(), SearchError> {
        let writer = Arc::clone(self.writer.as_ref().ok_or(SearchError::ReadOnly)?);
        let doc_owned = document.clone();
        let reader = self.reader.clone();
        let pending_docs = Arc::clone(&self.pending_docs);
        let policy = self.commit_policy;
        let fields = self.fields;
        tokio::task::spawn_blocking(move || {
            let mut w = writer.lock().map_err(|_| SearchError::LockPoisoned)?;
            let user_norm = doc_owned.user.to_ascii_lowercase();
            let key = make_doc_key(&user_norm, &doc_owned.folder, &doc_owned.mail_id);
            w.delete_term(Term::from_field_text(fields.doc_key, &key));
            w.add_document(doc!(
                fields.doc_key => key,
                fields.user => user_norm,
                fields.folder => doc_owned.folder.as_str().to_string(),
                fields.mail_id => doc_owned.mail_id.to_string(),
                fields.uid => u64::from(doc_owned.uid),
                fields.from => doc_owned.from,
                fields.to => doc_owned.to,
                fields.subject => doc_owned.subject,
                fields.body => doc_owned.body,
            ))?;
            let pending = pending_docs.fetch_add(1, Ordering::Relaxed) + 1;
            let commit_now = match policy {
                CommitPolicy::Immediate => true,
                CommitPolicy::Batched { max_docs, .. } => pending >= max_docs.max(1),
            };
            if commit_now {
                w.commit()?;
                reader.reload()?;
                pending_docs.store(0, Ordering::Relaxed);
            }
            Ok::<(), SearchError>(())
        })
        .await
        .map_err(|err| SearchError::Join(err.to_string()))?
    }

    async fn remove_mail(
        &self,
        user: &str,
        folder: &FolderId,
        mail_id: &MailId,
    ) -> Result<(), SearchError> {
        let writer = Arc::clone(self.writer.as_ref().ok_or(SearchError::ReadOnly)?);
        let key = make_doc_key(user, folder, mail_id);
        let reader = self.reader.clone();
        let pending_docs = Arc::clone(&self.pending_docs);
        let policy = self.commit_policy;
        let key_field = self.fields.doc_key;
        tokio::task::spawn_blocking(move || {
            let mut w = writer.lock().map_err(|_| SearchError::LockPoisoned)?;
            w.delete_term(Term::from_field_text(key_field, &key));
            let pending = pending_docs.fetch_add(1, Ordering::Relaxed) + 1;
            let commit_now = match policy {
                CommitPolicy::Immediate => true,
                CommitPolicy::Batched { max_docs, .. } => pending >= max_docs.max(1),
            };
            if commit_now {
                w.commit()?;
                reader.reload()?;
                pending_docs.store(0, Ordering::Relaxed);
            }
            Ok::<(), SearchError>(())
        })
        .await
        .map_err(|err| SearchError::Join(err.to_string()))?
    }

    async fn flush(&self) -> Result<(), SearchError> {
        let writer = Arc::clone(self.writer.as_ref().ok_or(SearchError::ReadOnly)?);
        let reader = self.reader.clone();
        let pending_docs = Arc::clone(&self.pending_docs);
        tokio::task::spawn_blocking(move || {
            let mut w = writer.lock().map_err(|_| SearchError::LockPoisoned)?;
            w.commit()?;
            reader.reload()?;
            pending_docs.store(0, Ordering::Relaxed);
            Ok::<(), SearchError>(())
        })
        .await
        .map_err(|err| SearchError::Join(err.to_string()))?
    }

    async fn clear(&self) -> Result<(), SearchError> {
        let writer = Arc::clone(self.writer.as_ref().ok_or(SearchError::ReadOnly)?);
        let reader = self.reader.clone();
        let pending_docs = Arc::clone(&self.pending_docs);
        tokio::task::spawn_blocking(move || {
            let mut w = writer.lock().map_err(|_| SearchError::LockPoisoned)?;
            w.delete_all_documents()?;
            w.commit()?;
            reader.reload()?;
            pending_docs.store(0, Ordering::Relaxed);
            Ok::<(), SearchError>(())
        })
        .await
        .map_err(|err| SearchError::Join(err.to_string()))?
    }

    async fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, SearchError> {
        let trimmed = query.text.trim();
        if trimmed.is_empty() || query.limit == 0 {
            return Ok(Vec::new());
        }

        let index = self.index.clone();
        let reader = self.reader.clone();
        let is_read_only = self.writer.is_none();
        let fields = self.fields;
        let user_norm = query.user.to_ascii_lowercase();
        let folder_filter = query.folder.as_ref().map(|f| f.as_str().to_string());
        let search_field = query.field;
        let query_text = trimmed.to_string();
        let limit = query.limit;

        tokio::task::spawn_blocking(move || {
            if is_read_only {
                let _ = reader.reload();
            }
            let searcher = reader.searcher();
            let mut clauses: Vec<(Occur, Box<dyn Query>)> = vec![(
                Occur::Must,
                Box::new(TermQuery::new(
                    Term::from_field_text(fields.user, &user_norm),
                    IndexRecordOption::Basic,
                )),
            )];
            if let Some(folder_name) = folder_filter {
                clauses.push((
                    Occur::Must,
                    Box::new(TermQuery::new(
                        Term::from_field_text(fields.folder, &folder_name),
                        IndexRecordOption::Basic,
                    )),
                ));
            }

            let target_fields = match search_field {
                SearchField::From => vec![fields.from],
                SearchField::To => vec![fields.to],
                SearchField::Subject => vec![fields.subject],
                SearchField::Body => vec![fields.body],
                SearchField::AllText => {
                    vec![fields.from, fields.to, fields.subject, fields.body]
                }
            };
            let parser = QueryParser::for_index(&index, target_fields);
            let (text_query, _errors) = parser.parse_query_lenient(&query_text);
            clauses.push((Occur::Must, text_query));

            let combined = BooleanQuery::new(clauses);
            let top_docs =
                searcher.search(&combined, &TopDocs::with_limit(limit).order_by_score())?;
            let mut hits = Vec::with_capacity(top_docs.len());
            for (score, addr) in top_docs {
                let doc: TantivyDocument = searcher.doc(addr)?;
                let Some(mail_id_str) = doc.get_first(fields.mail_id).and_then(|v| v.as_str())
                else {
                    continue;
                };
                let Ok(mail_id) = MailId::parse(mail_id_str) else {
                    continue;
                };
                let uid_u64 = doc
                    .get_first(fields.uid)
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                hits.push(SearchHit {
                    mail_id,
                    uid: u32::try_from(uid_u64).unwrap_or(u32::MAX),
                    score,
                });
            }
            Ok::<Vec<SearchHit>, SearchError>(hits)
        })
        .await
        .map_err(|err| SearchError::Join(err.to_string()))?
    }
}

/// Extracts a [`SearchDocument`] from a canonical [`Mail`] by parsing RFC 5322 headers
/// (`From`, `To`, `Subject`) and decoding UTF-8 lossily for the body.
#[must_use]
pub fn extract_search_document(
    user: &str,
    folder: &FolderId,
    uid: u32,
    mail: &Mail,
) -> SearchDocument {
    let raw = String::from_utf8_lossy(mail.message.as_slice());
    let (headers_raw, body_raw) = split_headers_and_body(&raw);
    let mut from = String::new();
    let mut to = String::new();
    let mut subject = String::new();

    for (name, value) in parse_unfolded_headers(headers_raw) {
        if name.eq_ignore_ascii_case("from") {
            if !from.is_empty() {
                from.push(' ');
            }
            from.push_str(&value);
        } else if name.eq_ignore_ascii_case("to") {
            if !to.is_empty() {
                to.push(' ');
            }
            to.push_str(&value);
        } else if name.eq_ignore_ascii_case("subject") {
            if !subject.is_empty() {
                subject.push(' ');
            }
            subject.push_str(&value);
        }
    }

    SearchDocument {
        mail_id: mail.id,
        user: user.to_string(),
        folder: folder.clone(),
        uid,
        from,
        to,
        subject,
        body: body_raw.to_string(),
    }
}

fn split_headers_and_body(raw: &str) -> (&str, &str) {
    if let Some(pos) = raw.find("\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.find("\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, "")
    }
}

fn parse_unfolded_headers(headers_raw: &str) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in headers_raw.lines() {
        let trimmed_line = line.trim_end_matches('\r');
        if trimmed_line.starts_with(' ') || trimmed_line.starts_with('\t') {
            if let Some((_, val)) = headers.last_mut() {
                val.push(' ');
                val.push_str(trimmed_line.trim());
            }
            continue;
        }
        if let Some((name, val)) = trimmed_line.split_once(':') {
            headers.push((name.trim().to_string(), val.trim().to_string()));
        }
    }
    headers
}

/// Rebuilds the search index for a single `(user, folder)` pair from canonical storage.
///
/// # Errors
///
/// Returns [`SearchError`] if listing references, loading payloads, or indexing fails.
pub async fn rebuild_user_folder(
    index: &dyn SearchIndex,
    mail_repo: &dyn MailRepository,
    mailbox_repo: &dyn MailboxRepository,
    user: &str,
    folder: &FolderId,
) -> Result<usize, SearchError> {
    let refs = mailbox_repo.list_references(user, folder).await?;
    let mut count = 0usize;
    for msg_ref in refs {
        let mail = mail_repo.load(&msg_ref.mail_id).await?;
        let doc = extract_search_document(user, folder, msg_ref.uid.get(), &mail);
        index.index_document(&doc).await?;
        count += 1;
    }
    Ok(count)
}

/// Returns the crate identifier for smoke testing.
#[must_use]
pub fn crate_name() -> &'static str {
    "meghaduta-search"
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use meghaduta_domain::{EmailAddress, Envelope, ForwardPath, Hostname, Message, ReversePath};

    use super::*;

    fn sample_mail(raw: &'static [u8]) -> Result<Mail, DomainError> {
        let ehlo = Hostname::parse("mx1.example.com")?;
        let rcpt = ForwardPath::new(EmailAddress::parse("alice@example.org")?);
        let env = Envelope::new(ReversePath::Null, vec![rcpt], ehlo, 100)?;
        Ok(Mail::new(env, Message::from_bytes(Bytes::from_static(raw))))
    }

    #[tokio::test]
    async fn tantivy_index_search_user_isolation_and_removal(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let idx = TantivySearchIndex::open_in_memory()?;
        let inbox = FolderId::inbox();
        let sent = FolderId::parse("Sent")?;

        let m1 = sample_mail(
            b"From: bob@example.net\r\nTo: alice@example.org\r\nSubject: Rust async\r\n  deep dive\r\n\r\nTantivy makes email search blazing fast.",
        )?;
        let m2 = sample_mail(
            b"From: carol@example.net\r\nTo: alice@example.org\r\nSubject: Quarterly report\r\n\r\nNothing about systems programming here.",
        )?;
        let m3 = sample_mail(
            b"From: bob@example.net\r\nTo: dave@example.org\r\nSubject: Rust async\r\n\r\nPrivate mail for Dave.",
        )?;

        idx.index_document(&extract_search_document("alice", &inbox, 1, &m1))
            .await?;
        idx.index_document(&extract_search_document("alice", &sent, 2, &m2))
            .await?;
        idx.index_document(&extract_search_document("dave", &inbox, 1, &m3))
            .await?;

        // Subject query hits only Alice's message (user isolation enforced).
        let hits = idx
            .search(&SearchQuery {
                user: "alice".to_string(),
                folder: Some(inbox.clone()),
                field: SearchField::Subject,
                text: "deep dive".to_string(),
                limit: 10,
            })
            .await?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].mail_id, m1.id);
        assert_eq!(hits[0].uid, 1);

        // Body query.
        let body_hits = idx
            .search(&SearchQuery {
                user: "alice".to_string(),
                folder: None,
                field: SearchField::Body,
                text: "blazing".to_string(),
                limit: 10,
            })
            .await?;
        assert_eq!(body_hits.len(), 1);
        assert_eq!(body_hits[0].mail_id, m1.id);

        // From query.
        let from_hits = idx
            .search(&SearchQuery {
                user: "alice".to_string(),
                folder: Some(sent),
                field: SearchField::From,
                text: "carol".to_string(),
                limit: 10,
            })
            .await?;
        assert_eq!(from_hits.len(), 1);
        assert_eq!(from_hits[0].mail_id, m2.id);

        // Removal works idempotently.
        idx.remove_mail("alice", &inbox, &m1.id).await?;
        let after_del = idx
            .search(&SearchQuery {
                user: "alice".to_string(),
                folder: Some(inbox),
                field: SearchField::AllText,
                text: "tantivy".to_string(),
                limit: 10,
            })
            .await?;
        assert!(after_del.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn tantivy_disk_index_persists_across_reopen() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("meghaduta_search_{}", MailId::new()));
        let inbox = FolderId::inbox();
        let mail = sample_mail(b"From: a@b.com\r\nSubject: Persist check\r\n\r\nHello disk")?;
        {
            let idx = TantivySearchIndex::open(&dir)?;
            idx.index_document(&extract_search_document("alice", &inbox, 7, &mail))
                .await?;
        }
        let reopened = TantivySearchIndex::open(&dir)?;
        let hits = reopened
            .search(&SearchQuery {
                user: "alice".to_string(),
                folder: Some(inbox),
                field: SearchField::Subject,
                text: "persist".to_string(),
                limit: 10,
            })
            .await?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].mail_id, mail.id);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn tantivy_batched_commits_flush_on_threshold_and_explicit_flush(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let idx = TantivySearchIndex::open_in_memory()?.with_commit_policy(CommitPolicy::Batched {
            max_docs: 2,
            max_interval: Duration::from_secs(60),
        });
        let inbox = FolderId::inbox();
        let m1 = sample_mail(b"From: a@b.com\r\nSubject: Batch one\r\n\r\nalpha")?;
        let m2 = sample_mail(b"From: a@b.com\r\nSubject: Batch two\r\n\r\nbeta")?;
        let m3 = sample_mail(b"From: a@b.com\r\nSubject: Batch three\r\n\r\ngamma")?;

        idx.index_document(&extract_search_document("alice", &inbox, 1, &m1))
            .await?;
        assert_eq!(idx.pending_count(), 1);
        let before = idx
            .search(&SearchQuery {
                user: "alice".to_string(),
                folder: Some(inbox.clone()),
                field: SearchField::Body,
                text: "alpha".to_string(),
                limit: 10,
            })
            .await?;
        assert!(before.is_empty());

        // Second doc reaches max_docs=2 -> triggers automatic commit!
        idx.index_document(&extract_search_document("alice", &inbox, 2, &m2))
            .await?;
        assert_eq!(idx.pending_count(), 0);
        let after_auto = idx
            .search(&SearchQuery {
                user: "alice".to_string(),
                folder: Some(inbox.clone()),
                field: SearchField::Body,
                text: "alpha".to_string(),
                limit: 10,
            })
            .await?;
        assert_eq!(after_auto.len(), 1);

        // Third doc stays buffered until explicit flush().
        idx.index_document(&extract_search_document("alice", &inbox, 3, &m3))
            .await?;
        assert_eq!(idx.pending_count(), 1);
        idx.flush().await?;
        assert_eq!(idx.pending_count(), 0);
        let after_flush = idx
            .search(&SearchQuery {
                user: "alice".to_string(),
                folder: Some(inbox),
                field: SearchField::Body,
                text: "gamma".to_string(),
                limit: 10,
            })
            .await?;
        assert_eq!(after_flush.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn tantivy_open_read_only_coexists_with_active_writer(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("meghaduta_search_ro_{}", MailId::new()));
        let inbox = FolderId::inbox();
        let mail = sample_mail(b"From: a@b.com\r\nSubject: Shared index\r\n\r\nVisible live")?;

        let writer = TantivySearchIndex::open(&dir)?;
        let reader = TantivySearchIndex::open_read_only(&dir)?;

        writer
            .index_document(&extract_search_document("alice", &inbox, 1, &mail))
            .await?;

        let hits = reader
            .search(&SearchQuery {
                user: "alice".to_string(),
                folder: Some(inbox),
                field: SearchField::Subject,
                text: "shared".to_string(),
                limit: 10,
            })
            .await?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].mail_id, mail.id);

        let err = reader.clear().await;
        assert!(matches!(err, Err(SearchError::ReadOnly)));

        drop(reader);
        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
