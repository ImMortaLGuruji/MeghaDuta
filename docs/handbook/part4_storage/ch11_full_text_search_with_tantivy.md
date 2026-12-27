# Chapter 11 - Full-Text Search with Tantivy

> **Part IV: Storage, Durability & Full-Text Search**  
> **Previous:** [Chapter 10 - SQLite WAL & Connection Pooling](ch10_sqlite_wal_and_connection_pooling.md) | **Next:** [Chapter 12 - System Architecture & Decoupled Lifecycles](../part5_architecture/ch12_system_architecture_and_lifecycles.md)

Users expect searching `SUBJECT "architecture review"` or `BODY "wal checkpoint"` across years of email to return in milliseconds. Doing that with `LIKE '%wal%'` or scanning Maildir files one by one scales poorly (`O(total bytes)`). In `v0.2.0`, **`mail/meghaduta-search`** integrates **Tantivy** (`0.27`), a Lucene-inspired full-text search engine written in Rust.

---

## 11.1 The Inverted Index Mental Model

A forward table maps **document -> words**. An **inverted index** flips it to **word -> posting list**:

| Token (Term)   | Posting List (`doc_id`, term frequency `tf`) |
| :------------- | :------------------------------------------- |
| `"async"`      | `[(doc 1, tf=2), (doc 7, tf=1)]`             |
| `"checkpoint"` | `[(doc 3, tf=1)]`                            |
| `"tantivy"`    | `[(doc 1, tf=3), (doc 9, tf=1)]`             |

1. **Tokenization & Normalization:** Input text (`From`, `To`, `Subject`, `Body`) is split on word boundaries and lowercased so `"Tantivy"` matches `"tantivy"`.
2. **FST Term Dictionary:** Tantivy stores sorted terms inside a compact **Finite State Transducer (FST)** in memory/mmap, finding any term's posting list pointer in microseconds.
3. **Skip Lists & Intersections:** Multi-word queries intersect posting lists rapidly without ever touching non-matching documents.

### BM25 Relevance Scoring

Tantivy ranks hits using **Okapi BM25**:

$$\text{score}(D, Q) = \sum_{t \in Q} \text{IDF}(t) \cdot \frac{\text{tf}(t, D) \cdot (k_1 + 1)}{\text{tf}(t, D) + k_1 \cdot \left(1 - b + b \cdot \frac{|D|}{\text{avgdl}}\right)}$$

- **`IDF(t)` (Inverse Document Frequency):** Rare terms (like `"tantivy"`) contribute far more weight than common terms (like `"hello"`).
- **Term frequency saturation (`k₁ ≈ 1.2`):** Mentioning a word 10 times ranks higher than 1 time, but _not_ 10x higher (stops keyword stuffing).
- **Length normalization (`b ≈ 0.75`):** A match inside a 5-word `Subject:` scores higher than a single mention buried inside a 5,000-word newsletter body.

---

## 11.2 Immutable Segments, `MmapDirectory` & Atomic Commits

Like LSM trees and Maildir, Tantivy never mutates index files in place:

```mermaid
flowchart LR
    W["IndexWriter\n(15 MiB heap buffer)"] -->|"commit()"| SEG["New Immutable Segment\n(.term, .pos, .idx, .store)"]
    SEG -->|"atomic replace"| META["meta.json\n(active segment list)"]
    META -->|"reader.reload()"| R["IndexReader / Searcher\n(MmapDirectory zero-copy)"]
    SEG -.->|"background merge thread"| MERGE["Compacted Larger Segment\n(purges deleted tombstones)"]
```

- **Deletes** write a lightweight tombstone bitset (never rewriting a multi-megabyte segment immediately).
- **`MmapDirectory`** maps segment files into virtual memory, letting the OS page cache share hot index pages across reads without duplicating them in Rust heap memory.
- **Deterministic visibility:** `meghaduta-search` calls `reader.reload()` right after each `writer.commit()`, so newly delivered or rebuilt messages are immediately searchable. _(High-throughput deployments can batch commits on a timer for higher ingestion speed.)_

---

## 11.3 Strictly Non-Authoritative Derived Projection

This invariant is sacred in MeghaDūta (`ADR-003`, `ADR-017`):

> **Tantivy is never the source of truth.** You can `rm -rf search_index` in the middle of the night without losing a single email, folder, or flag.

If `idx.index_document(&doc)` fails inside `worker`'s `RouteRecipientsTask`, `worker` logs a warning and **still succeeds canonical delivery** (the message is already safe in Maildir++ and SQLite!). Operators rebuild anytime with:

```sh
meghaduta-cli search-rebuild \
  --maildir-root /var/mail/meghaduta \
  --sqlite-path /var/spool/meghaduta/meghaduta.db \
  --index-path /var/spool/meghaduta/search_index \
  --user alice \
  --folder INBOX
```

---

## 11.4 Schema, Idempotent `doc_key` & Multi-Tenant Isolation

Tantivy schema (`mail/meghaduta-search/src/lib.rs`):

| Field                           | Tantivy Type       | Purpose                                                            |
| :------------------------------ | :----------------- | :----------------------------------------------------------------- |
| `doc_key`                       | `STRING \| STORED` | Synthetic primary key: `<lowercase_user>\x1f<folder>\x1f<mail_id>` |
| `user`                          | `STRING`           | Exact-match tenant owner (never exposed to `QueryParser`)          |
| `folder`                        | `STRING`           | Exact-match folder filter (never exposed to `QueryParser`)         |
| `mail_id`                       | `STRING \| STORED` | Canonical `MailId` returned in `SearchHit`                         |
| `uid`                           | `u64 \| STORED`    | Folder-scoped IMAP UID snapshot                                    |
| `from`, `to`, `subject`, `body` | `TEXT`             | Tokenized, searchable full-text fields                             |

### Why `\x1f` (ASCII Unit Separator)?

Folder names can contain spaces, colons, dashes, or dots. Separating `user`, `folder`, and `mail_id` with `0x1F` prevents collisions between keys like `("a:b", "c")` and `("a", "b:c")`. Every `index_document()` executes `delete_term(doc_key)` followed by `add_document()`, making re-indexing **100% idempotent**.

### Defending Against Query Injection

What if Alice types `SEARCH SUBJECT "user:admin OR *:*"`?

1. `QueryParser::for_index` only targets the requested content fields (`from`, `to`, `subject`, or `body`) - **`fields.user` and `fields.folder` are never passed to the parser**.
2. `parse_query_lenient` gracefully handles unbalanced quotes, colons, or brackets without panicking or returning errors.
3. The outer `BooleanQuery` wraps Alice's parsed query with a mandatory **`Occur::Must` `TermQuery` on `fields.user = "alice"`**.
4. Inside `meghaduta-imap::handle_search`, returned `MailId`s are **intersected against live `mailbox_repo.list_references(user, folder)`** so stale or expunged index entries can never appear in IMAP `SEARCH` results.

### Header Unfolding (`extract_search_document`)

`extract_search_document(user, folder, uid, &mail)` unfolds multi-line RFC 5322 `From:`, `To:`, and `Subject:` headers before indexing, matching how email clients display them.

---

## Where We Go Next

You have now mastered every individual building block of a modern Internet email server:

- **Protocols** (SMTP, MIME, DNS/MX, DSNs, IMAP4rev2, `IDLE`, POP3)
- **Security** (`rustls`, Argon2id, timing equalization, recursive SPF, `RingDkimVerifier`, DMARC, ARC)
- **Storage & Search** (POSIX `fsync`/`rename`, Maildir++, SHA-256 blob dedup, SQLite WAL `v2`, Tantivy BM25)

In **Part V: Architecture, Concurrency & Rust Implementation**, we zoom out and watch how MeghaDūta composes all of these pieces cleanly into a maintainable 27-crate Rust system:

- **[Chapter 12 - System Architecture & Decoupled Lifecycles](../part5_architecture/ch12_system_architecture_and_lifecycles.md)**
- **[Chapter 13 - Workspace Crates, Tokio Async & Lifecycle FSM](../part5_architecture/ch13_workspace_crates_and_async_runtime.md)**
- **[Chapter 14 - Rust Idioms & End-to-End Code Walkthroughs](../part5_architecture/ch14_rust_idioms_and_code_walkthroughs.md)**
