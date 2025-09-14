# slimbox

A fast Rust CLI that **slims large MBOX archives** by **externalizing attachments**:

- Extracts attachments from emails
- Deduplicates by **SHA-256** (content hash) → stable **UUID**
- Compresses externalized data with **zstd** (`.zst`)
- Replaces attachments in the message with a small **placeholder** referencing the UUID
- Adds `X-Attachment-External:` header summarizing extractions
- Optional **JSONL manifest** mapping each extracted attachment to its message

Result: a lighter, searchable `.mbox` plus a directory of compressed, de-duplicated blobs.

---

## Features

- Streaming MBOX processing (no need to load the whole file into RAM)
- Original input is never modified (writes a new MBOX)
- SHA-256 → UUID de-duplication (identical attachments stored once)
- zstd compression for compact storage
- Manifest with message metadata (Message-ID, Subject, Date)
- Filters by size, extension, and MIME type