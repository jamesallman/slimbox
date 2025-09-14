use clap::Parser;
use mailparse::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions, create_dir_all};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use time::macros::format_description;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
    /// Input MBOX
    input: String,
    /// Output MBOX
    output: String,
    /// Directory for extracted attachments
    #[arg(long, default_value = "attachments")]
    attachments_dir: String,
    /// JSONL manifest path (append mode)
    #[arg(long)]
    manifest: Option<String>,
    /// Strip attachments >= this size (MB)
    #[arg(long, default_value_t = 10)]
    min_size_mb: usize,
    /// Remove ALL attachments (overrides size filter)
    #[arg(long)]
    remove_all: bool,
    /// Keep extensions (comma-separated, e.g. ".pdf,.csv")
    #[arg(long, default_value = "")]
    keep_ext: String,
    /// Keep content-types (comma-separated, e.g. "application/pdf,image/png")
    #[arg(long, default_value = "")]
    keep_ctype: String,
    /// Flush progress every N messages
    #[arg(long, default_value_t = 1000)]
    every: usize,
}

#[derive(Serialize)]
struct ManifestRow<'a> {
    uuid: String,
    sha256: String,
    file_path: String,
    original_filename: String,
    content_type: String,
    size_bytes: usize,
    message_id: Option<&'a str>,
    subject: Option<&'a str>,
    date: Option<&'a str>,
}

fn human(n: usize) -> String {
    let mut v = n as f64;
    for u in ["B", "KB", "MB", "GB", "TB"] {
        if v < 1024.0 {
            return format!("{:.1} {}", v, u);
        }
        v /= 1024.0;
    }
    format!("{:.1} PB", v)
}

fn is_attachment(pm: &ParsedMail) -> bool {
    let cdisp = pm.get_content_disposition();
    if matches!(cdisp.disposition, DispositionType::Attachment) {
        return true;
    }
    if let Some(fname) = cdisp.params.get("filename") {
        if !fname.is_empty() {
            return true;
        }
    }
    let ct = pm.ctype.mimetype.to_lowercase();
    ct.starts_with("application/")
        || ct.starts_with("image/")
        || ct.starts_with("audio/")
        || ct.starts_with("video/")
}

fn filename_of(pm: &ParsedMail) -> String {
    let cd = pm.get_content_disposition();
    if let Some(fname) = cd.params.get("filename") {
        if !fname.is_empty() {
            return fname.to_string();
        }
    }
    if let Some(name) = pm.ctype.params.get("name") {
        if !name.is_empty() {
            return name.to_string();
        }
    }
    "(no filename)".to_string()
}

fn ext_of(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    if let Some(pos) = base.rfind('.') {
        format!(".{}", base[pos + 1..].to_lowercase())
    } else {
        String::new()
    }
}

fn should_strip(
    pm: &ParsedMail,
    min_bytes: usize,
    remove_all: bool,
    keep_ext: &[String],
    keep_ctype: &[String],
) -> (bool, usize) {
    if !is_attachment(pm) {
        return (false, 0);
    }
    let size = pm.get_body_raw().map(|b| b.len()).unwrap_or(0);
    let fnm = filename_of(pm);
    let ext = ext_of(&fnm);
    let ctype = pm.ctype.mimetype.to_lowercase();

    let kept_ext = !ext.is_empty() && keep_ext.contains(&ext);
    let kept_ct = keep_ctype
        .iter()
        .any(|k| ctype == *k || (k.ends_with("/*") && ctype.starts_with(&k[..k.len() - 1])));

    if kept_ext || kept_ct {
        return (false, size);
    }
    if remove_all {
        return (true, size);
    }
    (size >= min_bytes, size)
}

/// Derive an RFC-4122 UUID from a SHA-256 digest: take first 16 bytes, set variant & version=5.
fn uuid_from_sha256(digest: [u8; 32]) -> Uuid {
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    // Set version (4 high bits of byte 6): 0101 for v5
    b[6] = (b[6] & 0x0F) | (5 << 4);
    // Set variant (10x): 0b10xx in high bits of byte 8
    b[8] = (b[8] & 0x3F) | 0x80;
    Uuid::from_bytes(b)
}

fn hash_sha256(bytes: &[u8]) -> ([u8; 32], String) {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    let hexstr = hex::encode(digest);
    (arr, hexstr)
}

fn write_zstd_if_missing(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    let f = File::create(path)?;
    let mut enc = zstd::Encoder::new(f, 9)?;
    enc.write_all(bytes)?;
    enc.finish()?;
    Ok(true)
}

/// Returns (rebuilt_raw, manifest_rows, removed_summaries)
fn rebuild_message_with_extractions<'h>(
    pm: &ParsedMail<'h>,
    args: &Args,
    min_bytes: usize,
    keep_ext: &[String],
    keep_ctype: &[String],
    att_dir: &Path,
    msg_headers: (&'h str, &'h str, &'h str),
) -> (Vec<u8>, Vec<ManifestRow<'h>>, Vec<String>) {
    if pm.subparts.is_empty() {
        let (strip, size) = should_strip(pm, min_bytes, args.remove_all, keep_ext, keep_ctype);
        if strip {
            let body = pm.get_body_raw().unwrap_or_default();
            let (digest, sha_hex) = hash_sha256(&body);
            let uuid = uuid_from_sha256(digest).to_string();
            let file_name = format!("{uuid}.zst");
            let file_path = att_dir.join(&file_name);
            let _ = write_zstd_if_missing(&file_path, &body); // dedupe: if exists, skip writing

            // Placeholder MIME part with reference
            let orig_name = filename_of(pm);
            let ctype = pm.ctype.mimetype.to_string();
            let placeholder = format!(
                "Content-Type: text/plain; charset=utf-8\r\n\
Content-Description: Attachment externalized\r\n\
Content-Disposition: inline\r\n\
\r\n\
[Attachment externalized]\n\
Filename: {orig}\n\
Content-Type: {ct}\n\
Original-Size: {size}\n\
External-File: {path}\n\
UUID: {uuid}\n\
SHA256: {sha}\n",
                orig = orig_name,
                ct = ctype,
                size = human(size),
                path = file_path.display(),
                uuid = uuid,
                sha = sha_hex
            );

            let (mid, subj, date) = msg_headers;
            let row = ManifestRow {
                uuid,
                sha256: sha_hex,
                file_path: file_path.display().to_string(),
                original_filename: orig_name,
                content_type: ctype.clone(),
                size_bytes: size,
                message_id: if mid.is_empty() { None } else { Some(mid) },
                subject: if subj.is_empty() { None } else { Some(subj) },
                date: if date.is_empty() { None } else { Some(date) },
            };
            let removed_summary = format!("{fn} ({ct}, {sz}) => {fp}",
                fn = row.original_filename, ct = row.content_type, sz = human(size), fp = row.file_path);

            return (placeholder.into_bytes(), vec![row], vec![removed_summary]);
        } else {
            return (pm.raw_bytes.to_vec(), vec![], vec![]);
        }
    }

    let mut manifest_rows = Vec::new();
    let mut removed_summaries = Vec::new();

    let mut out = Vec::<u8>::new();
    if let Some(split_idx) = find_header_body_split(pm.raw_bytes) {
        out.extend_from_slice(&pm.raw_bytes[..split_idx]);
    } else {
        out.extend_from_slice(pm.raw_bytes);
    }
    if !out.ends_with(b"\r\n\r\n") {
        if out.ends_with(b"\r\n") {
            out.extend_from_slice(b"\r\n");
        } else {
            out.extend_from_slice(b"\r\n\r\n");
        }
    }

    let boundary = pm.ctype.params.get("boundary").cloned().unwrap_or_default();
    if boundary.is_empty() {
        return (pm.raw_bytes.to_vec(), vec![], vec![]);
    }

    let sep = format!("--{}\r\n", boundary);
    let end = format!("--{}--\r\n", boundary);

    for sub in &pm.subparts {
        out.extend_from_slice(sep.as_bytes());
        let (rebuilt, rows, removed) = rebuild_message_with_extractions(
            sub,
            args,
            min_bytes,
            keep_ext,
            keep_ctype,
            att_dir,
            msg_headers,
        );
        out.extend_from_slice(&rebuilt);
        manifest_rows.extend(rows);
        removed_summaries.extend(removed);
    }
    out.extend_from_slice(end.as_bytes());

    (out, manifest_rows, removed_summaries)
}

fn header_val(pm: &ParsedMail, name: &str) -> String {
    pm.headers
        .iter()
        .find(|h| h.get_key_ref().eq_ignore_ascii_case(name))
        .map(|h| h.get_value())
        .unwrap_or_default()
}

fn write_processed_message<W: Write>(
    raw_msg: &[u8],
    out: &mut W,
    args: &Args,
    min_bytes: usize,
    keep_ext: &[String],
    keep_ctype: &[String],
    att_dir: &Path,
    manifest: &mut Option<BufWriter<File>>,
) -> io::Result<()> {
    // Preserve or synthesize "From " separator
    let mut lines = raw_msg.split(|&b| b == b'\n');
    if let Some(first) = lines.next() {
        if first.starts_with(b"From ") {
            out.write_all(first)?;
            out.write_all(b"\n")?;
        } else {
            let now = time::OffsetDateTime::now_utc();
            let fmt = format_description!(
                "[weekday] [month repr:short] [day padding:space] [hour repr:24]:[minute]:[second] [year]"
            );
            let stamp = now
                .format(fmt)
                .unwrap_or_else(|_| "Thu Jan  1 00:00:00 1970".to_string());
            out.write_all(format!("From MAILER-DAEMON {stamp}\n").as_bytes())?;
            out.write_all(first)?;
            out.write_all(b"\n")?;
        }
    }

    let parsed = match parse_mail(raw_msg) {
        Ok(p) => p,
        Err(_) => {
            out.write_all(raw_msg)?;
            return Ok(());
        }
    };

    let msg_id = header_val(&parsed, "Message-ID");
    let subject = header_val(&parsed, "Subject");
    let date = header_val(&parsed, "Date");

    let (rebuilt, rows, removed) = rebuild_message_with_extractions(
        &parsed,
        args,
        min_bytes,
        keep_ext,
        keep_ctype,
        att_dir,
        (&msg_id, &subject, &date),
    );

    let mut to_write = rebuilt;
    if !removed.is_empty() {
        if let Some(idx) = find_header_body_split(&to_write) {
            let mut head = Vec::new();
            head.extend_from_slice(&to_write[..idx]);
            head.extend_from_slice(
                format!("X-Attachment-External: {}\r\n", removed.join(" | ")).as_bytes(),
            );
            head.extend_from_slice(&to_write[idx..]);
            to_write = head;
        }
    }

    out.write_all(&to_write)?;
    if !to_write.ends_with(b"\n") {
        out.write_all(b"\n")?;
    }

    if let Some(mw) = manifest.as_mut() {
        for r in rows {
            serde_json::to_writer(&mut *mw, &r).ok();
            mw.write_all(b"\n").ok();
        }
        mw.flush().ok();
    }

    Ok(())
}

fn find_header_body_split(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn main() -> io::Result<()> {
    let args = Args::parse();

    let min_bytes = args.min_size_mb * 1024 * 1024;
    let keep_ext: Vec<String> = args
        .keep_ext
        .split(',')
        .filter_map(|s| {
            let t = s.trim().to_lowercase();
            (!t.is_empty()).then_some(t)
        })
        .collect();
    let keep_ctype: Vec<String> = args
        .keep_ctype
        .split(',')
        .filter_map(|s| {
            let t = s.trim().to_lowercase();
            (!t.is_empty()).then_some(t)
        })
        .collect();

    let att_dir = PathBuf::from(&args.attachments_dir);
    create_dir_all(&att_dir)?;

    let mut manifest_writer = if let Some(path) = &args.manifest {
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Some(BufWriter::new(f))
    } else {
        None
    };

    let infile = File::open(&args.input)?;
    let reader = BufReader::new(infile);

    let outfile = File::create(&args.output)?;
    let mut writer = BufWriter::new(outfile);

    let mut current = Vec::<u8>::new();
    let mut count: usize = 0;

    for line in reader.split(b'\n') {
        let line = line?;
        if line.starts_with(b"From ") && !current.is_empty() {
            write_processed_message(
                &current,
                &mut writer,
                &args,
                min_bytes,
                &keep_ext,
                &keep_ctype,
                &att_dir,
                &mut manifest_writer,
            )?;
            current.clear();
            count += 1;
            if count % args.every == 0 {
                writer.flush()?;
            }
        }
        current.extend_from_slice(&line);
        current.push(b'\n');
    }
    if !current.is_empty() {
        write_processed_message(
            &current,
            &mut writer,
            &args,
            min_bytes,
            &keep_ext,
            &keep_ctype,
            &att_dir,
            &mut manifest_writer,
        )?;
        count += 1;
    }

    writer.flush()?;
    eprintln!("Processed {} message(s). Output: {}", count, &args.output);
    Ok(())
}
