//! Wire format of one clipboard transfer.
//!
//! ```text
//! magic "BTCB" | version u8 | kind u8 | length u64 (big endian) | body
//! ```
//!
//! One frame per connection. The length is checked against a per-kind cap
//! before anything is allocated or written, and the body is never read past
//! it.
//!
//! Bodies:
//! - text: UTF-8
//! - image: width u32 | height u32 | RGBA pixels (width * height * 4)
//! - files: count u32, then per entry
//!   `type u8 (1 dir, 2 file) | path length u16 | path (UTF-8, '/'-separated)`
//!   and for files `size u64 | contents`. Directories come before their
//!   contents. Received files land in a fresh directory, under names that
//!   must already be safe, and only the top-level entries go on the
//!   clipboard.

use std::{
    collections::HashSet,
    io,
    path::{Path, PathBuf},
};
use thiserror::Error;
use tokio::{
    fs,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
};

const MAGIC: &[u8; 4] = b"BTCB";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 1 + 8;

const KIND_TEXT: u8 = 1;
const KIND_IMAGE: u8 = 2;
const KIND_FILES: u8 = 3;

const ENTRY_DIR: u8 = 1;
const ENTRY_FILE: u8 = 2;

/// Largest text accepted from a peer.
pub(crate) const MAX_TEXT: u64 = 16 * 1024 * 1024;
/// Largest image body (8K x 8K RGBA plus its size fields).
pub(crate) const MAX_IMAGE: u64 = 8 + 8192 * 8192 * 4;
/// Largest total of copied files (body bytes).
pub(crate) const MAX_FILES: u64 = 1024 * 1024 * 1024;
/// Most files and directories in one copy.
pub(crate) const MAX_ENTRIES: usize = 10_000;
/// Deepest directory nesting in one copy.
const MAX_DEPTH: usize = 32;
/// Longest single file name, in bytes.
const MAX_NAME: usize = 255;

/// What is on a clipboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ClipContent {
    Text(String),
    Image(Image),
    /// local paths: the originals on the sending side, the received copies
    /// on the other
    Files(Vec<PathBuf>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Image {
    pub(crate) width: u32,
    pub(crate) height: u32,
    /// `width * height * 4` bytes
    pub(crate) rgba: Vec<u8>,
}

impl ClipContent {
    pub(crate) fn describe(&self) -> String {
        match self {
            ClipContent::Text(t) => format!("text, {} bytes", t.len()),
            ClipContent::Image(i) => format!("image, {}x{}", i.width, i.height),
            ClipContent::Files(f) => format!("{} file(s)", f.len()),
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum FrameError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("not a boundtree clipboard frame")]
    BadMagic,
    #[error("unsupported clipboard frame version {0}")]
    Version(u8),
    #[error("unknown clipboard content kind {0}")]
    Kind(u8),
    #[error("clipboard content too large: {len} bytes (limit {max})")]
    TooLarge { len: u64, max: u64 },
    #[error("clipboard text is not valid UTF-8")]
    Utf8,
    #[error("malformed clipboard content: {0}")]
    Malformed(&'static str),
    #[error("unsafe file name in clipboard: {0:?}")]
    UnsafeName(String),
    #[error("too many files ({0}, limit {MAX_ENTRIES})")]
    TooManyEntries(usize),
    #[error("a file changed while it was being sent")]
    Changed,
}

/// Header of a frame: what follows and how long it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    kind: u8,
    pub(crate) len: u64,
}

impl Header {
    /// does this frame put files on disk?
    pub(crate) fn has_files(&self) -> bool {
        self.kind == KIND_FILES
    }
}

/// One file or directory of a files copy, relative to the copy's root.
#[derive(Clone, Debug)]
struct Entry {
    /// path components, already made safe by [`safe_name`]
    rel: Vec<String>,
    /// for files: where to read it and how many bytes
    file: Option<(PathBuf, u64)>,
}

/// Content ready to be written: header plus what the body is made from.
pub(crate) struct Outgoing<'a> {
    pub(crate) header: Header,
    body: Body<'a>,
}

enum Body<'a> {
    Bytes(&'a [u8]),
    Image(&'a Image),
    Files(Vec<Entry>),
}

/// Builds the frame for `content`; for files this walks them (skipping
/// symlinks) and fails if the copy is over the caps.
pub(crate) async fn prepare(content: &ClipContent) -> Result<Outgoing<'_>, FrameError> {
    match content {
        ClipContent::Text(t) => {
            let len = t.len() as u64;
            check_len(len, MAX_TEXT)?;
            Ok(Outgoing {
                header: Header {
                    kind: KIND_TEXT,
                    len,
                },
                body: Body::Bytes(t.as_bytes()),
            })
        }
        ClipContent::Image(image) => {
            let len = image_len(image.width, image.height)
                .filter(|&l| l == 8 + image.rgba.len() as u64)
                .ok_or(FrameError::Malformed(
                    "image size does not match its pixels",
                ))?;
            check_len(len, MAX_IMAGE)?;
            Ok(Outgoing {
                header: Header {
                    kind: KIND_IMAGE,
                    len,
                },
                body: Body::Image(image),
            })
        }
        ClipContent::Files(paths) => {
            let entries = walk(paths).await?;
            if entries.is_empty() {
                return Err(FrameError::Malformed("no files to send"));
            }
            let mut len = 4u64;
            for e in &entries {
                len += 1 + 2 + e.rel.join("/").len() as u64;
                if let Some((_, size)) = e.file {
                    len += 8 + size;
                }
            }
            check_len(len, MAX_FILES)?;
            Ok(Outgoing {
                header: Header {
                    kind: KIND_FILES,
                    len,
                },
                body: Body::Files(entries),
            })
        }
    }
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    out: &Outgoing<'_>,
) -> Result<(), FrameError> {
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(MAGIC);
    header[4] = VERSION;
    header[5] = out.header.kind;
    header[6..].copy_from_slice(&out.header.len.to_be_bytes());
    w.write_all(&header).await?;
    match &out.body {
        Body::Bytes(b) => w.write_all(b).await?,
        Body::Image(image) => {
            w.write_all(&image.width.to_be_bytes()).await?;
            w.write_all(&image.height.to_be_bytes()).await?;
            w.write_all(&image.rgba).await?;
        }
        Body::Files(entries) => {
            w.write_all(&(entries.len() as u32).to_be_bytes()).await?;
            for e in entries {
                let path = e.rel.join("/");
                let kind = if e.file.is_some() {
                    ENTRY_FILE
                } else {
                    ENTRY_DIR
                };
                w.write_all(&[kind]).await?;
                w.write_all(&(path.len() as u16).to_be_bytes()).await?;
                w.write_all(path.as_bytes()).await?;
                if let Some((src, size)) = &e.file {
                    w.write_all(&size.to_be_bytes()).await?;
                    let file = fs::File::open(src).await?;
                    let sent = tokio::io::copy(&mut file.take(*size), w).await?;
                    if sent != *size {
                        return Err(FrameError::Changed);
                    }
                }
            }
        }
    }
    w.flush().await?;
    Ok(())
}

pub(crate) async fn read_header<R: AsyncRead + Unpin>(r: &mut R) -> Result<Header, FrameError> {
    let mut header = [0u8; HEADER_LEN];
    r.read_exact(&mut header).await?;
    if &header[..4] != MAGIC {
        return Err(FrameError::BadMagic);
    }
    if header[4] != VERSION {
        return Err(FrameError::Version(header[4]));
    }
    let kind = header[5];
    let len = u64::from_be_bytes(header[6..].try_into().expect("8 bytes"));
    let max = match kind {
        KIND_TEXT => MAX_TEXT,
        KIND_IMAGE => MAX_IMAGE,
        KIND_FILES => MAX_FILES,
        k => return Err(FrameError::Kind(k)),
    };
    check_len(len, max)?;
    Ok(Header { kind, len })
}

/// Reads the body announced by `header`. Files are written into `dir`,
/// which must exist and be empty.
pub(crate) async fn read_body<R: AsyncRead + Unpin>(
    r: &mut R,
    header: Header,
    dir: &Path,
) -> Result<ClipContent, FrameError> {
    let mut body = r.take(header.len);
    let content = match header.kind {
        KIND_TEXT => {
            if header.len == 0 {
                return Err(FrameError::Malformed("empty text"));
            }
            let bytes = read_vec(&mut body, header.len).await?;
            ClipContent::Text(String::from_utf8(bytes).map_err(|_| FrameError::Utf8)?)
        }
        KIND_IMAGE => {
            let width = body.read_u32().await?;
            let height = body.read_u32().await?;
            if image_len(width, height) != Some(header.len) {
                return Err(FrameError::Malformed(
                    "image size does not match its length",
                ));
            }
            let rgba = read_vec(&mut body, header.len - 8).await?;
            ClipContent::Image(Image {
                width,
                height,
                rgba,
            })
        }
        KIND_FILES => ClipContent::Files(read_files(&mut body, dir).await?),
        k => return Err(FrameError::Kind(k)),
    };
    if body.limit() != 0 {
        return Err(FrameError::Malformed("trailing bytes"));
    }
    Ok(content)
}

fn check_len(len: u64, max: u64) -> Result<(), FrameError> {
    if len > max {
        Err(FrameError::TooLarge { len, max })
    } else {
        Ok(())
    }
}

/// body length of an image, `None` on overflow or an empty image
fn image_len(width: u32, height: u32) -> Option<u64> {
    if width == 0 || height == 0 {
        return None;
    }
    (width as u64)
        .checked_mul(height as u64)?
        .checked_mul(4)?
        .checked_add(8)
}

async fn read_vec<R: AsyncRead + Unpin>(r: &mut R, len: u64) -> Result<Vec<u8>, FrameError> {
    let len_usize = usize::try_from(len).map_err(|_| FrameError::Malformed("length"))?;
    // grows as data arrives: a peer announcing a large copy and stalling
    // does not get the memory up front
    let mut buf = Vec::with_capacity(len_usize.min(1 << 20));
    let got = r.take(len).read_to_end(&mut buf).await?;
    if got != len_usize {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    Ok(buf)
}

/// A file name that is safe to create on macOS and Windows, or `None` if
/// it cannot be made safe. Characters Windows forbids become `_`, trailing
/// dots and spaces too, and reserved device names get a `_` prefix.
pub(crate) fn safe_name(name: &str) -> Option<String> {
    if name.is_empty() || name == "." || name == ".." || name.len() > MAX_NAME {
        return None;
    }
    let mut safe: String = name
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
                // bidi controls make "exe" look like "pdf"
                || matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    let kept = safe.trim_end_matches(['.', ' ']).len();
    let trailing = safe.len() - kept;
    safe.truncate(kept);
    safe.extend(std::iter::repeat_n('_', trailing));
    // Windows ignores trailing spaces here too: "NUL .txt" is NUL
    let stem = safe
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|n| {
            n.chars().count() == 1 && n.chars().all(|c| c.is_ascii_digit() || "¹²³".contains(c))
        })
    };
    let reserved = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered("COM")
        || numbered("LPT");
    if reserved {
        safe.insert(0, '_');
    }
    (safe.len() <= MAX_NAME).then_some(safe)
}

/// Lists the copied files and directories (recursively), skipping symlinks
/// and names that cannot be sent.
async fn walk(paths: &[PathBuf]) -> Result<Vec<Entry>, FrameError> {
    let mut entries = Vec::new();
    let mut total = 0u64;
    // names taken in each folder, compared like macOS and Windows do (no case)
    let mut taken: HashSet<(Vec<String>, String)> = HashSet::new();
    // (source path, components of its parent)
    let mut stack: Vec<(PathBuf, Vec<String>)> = paths
        .iter()
        .rev()
        .map(|p| (p.clone(), Vec::new()))
        .collect();
    while let Some((path, parent)) = stack.pop() {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            log::warn!("clipboard: skipping {path:?}: name is not UTF-8");
            continue;
        };
        let Some(name) = safe_name(name) else {
            log::warn!("clipboard: skipping {path:?}: unusable name");
            continue;
        };
        let meta = match fs::symlink_metadata(&path).await {
            Ok(meta) => meta,
            Err(e) => {
                log::warn!("clipboard: skipping {path:?}: {e}");
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            log::info!("clipboard: skipping symlink {path:?}");
            continue;
        }
        let Some(name) = unique_name(&mut taken, &parent, name) else {
            log::warn!("clipboard: skipping {path:?}: too many files with that name");
            continue;
        };
        let mut rel = parent;
        rel.push(name);
        if rel.len() > MAX_DEPTH {
            return Err(FrameError::Malformed("folders nested too deep"));
        }
        if entries.len() >= MAX_ENTRIES {
            return Err(FrameError::TooManyEntries(entries.len() + 1));
        }
        if meta.is_dir() {
            let children = match list_dir(&path).await {
                Ok(children) => children,
                Err(e) => {
                    log::warn!("clipboard: skipping folder {path:?}: {e}");
                    continue;
                }
            };
            entries.push(Entry {
                rel: rel.clone(),
                file: None,
            });
            let mut children = children;
            children.sort();
            for child in children.into_iter().rev() {
                stack.push((child, rel.clone()));
            }
        } else if meta.is_file() {
            // found out now, not halfway through sending
            if let Err(e) = fs::File::open(&path).await {
                log::warn!("clipboard: skipping {path:?}: {e}");
                continue;
            }
            total = total.saturating_add(meta.len());
            check_len(total, MAX_FILES)?;
            entries.push(Entry {
                rel,
                file: Some((path, meta.len())),
            });
        }
    }
    Ok(entries)
}

async fn list_dir(path: &Path) -> io::Result<Vec<PathBuf>> {
    let mut dir = fs::read_dir(path).await?;
    let mut children = Vec::new();
    while let Some(child) = dir.next_entry().await? {
        children.push(child.path());
    }
    Ok(children)
}

/// `name`, or `name (2)`, `name (3)`, ... if a sibling already has it: two
/// copied files may share a name (Finder search results), or end up with
/// the same one once made safe.
fn unique_name(
    taken: &mut HashSet<(Vec<String>, String)>,
    parent: &[String],
    name: String,
) -> Option<String> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name.as_str(), ""),
    };
    std::iter::once(name.clone())
        .chain((2..100).map(|n| format!("{stem} ({n}){ext}")))
        .filter(|c| c.len() <= MAX_NAME)
        .find(|c| taken.insert((parent.to_vec(), c.to_lowercase())))
}

/// Receives the entries of a files copy into `dir` (reading at most what
/// `r` allows); returns the top-level paths created.
async fn read_files<R: AsyncRead + Unpin>(
    r: &mut tokio::io::Take<R>,
    dir: &Path,
) -> Result<Vec<PathBuf>, FrameError> {
    let count = r.read_u32().await? as usize;
    if count == 0 {
        return Err(FrameError::Malformed("no files"));
    }
    if count > MAX_ENTRIES {
        return Err(FrameError::TooManyEntries(count));
    }
    let mut top = Vec::new();
    for _ in 0..count {
        let kind = r.read_u8().await?;
        let path_len = r.read_u16().await? as u64;
        let path = String::from_utf8(read_vec(r, path_len).await?).map_err(|_| FrameError::Utf8)?;
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() > MAX_DEPTH {
            return Err(FrameError::Malformed("folders nested too deep"));
        }
        let mut target = dir.to_path_buf();
        for part in &parts {
            // the sender sanitizes names; anything unsafe is refused, not repaired
            match safe_name(part) {
                Some(safe) if safe == *part => target.push(part),
                _ => return Err(FrameError::UnsafeName(path.clone())),
            }
        }
        // no create_dir_all: every folder must have come as its own entry
        // first, and `dir` itself must still be there
        match kind {
            ENTRY_DIR => fs::create_dir(&target).await?,
            ENTRY_FILE => {
                let size = r.read_u64().await?;
                if size > r.limit() {
                    return Err(FrameError::Malformed("file larger than the copy"));
                }
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)
                    .await?;
                let got = tokio::io::copy(&mut (&mut *r).take(size), &mut file).await?;
                if got != size {
                    return Err(FrameError::Malformed("file cut short"));
                }
                file.flush().await?;
            }
            _ => return Err(FrameError::Malformed("unknown entry type")),
        }
        if parts.len() == 1 {
            top.push(target);
        }
    }
    if top.is_empty() {
        return Err(FrameError::Malformed("no top-level files"));
    }
    Ok(top)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A fresh, empty directory under the system temp dir, removed on drop.
    pub(crate) struct TempDir(pub(crate) PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "boundtree-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn encode(content: &ClipContent) -> Vec<u8> {
        let out = prepare(content).await.expect("prepare");
        let mut buf = Vec::new();
        write_frame(&mut buf, &out).await.expect("write");
        assert_eq!(buf.len() as u64, HEADER_LEN as u64 + out.header.len);
        buf
    }

    async fn decode(frame: &[u8], dir: &Path) -> Result<ClipContent, FrameError> {
        let mut r = frame;
        let header = read_header(&mut r).await?;
        read_body(&mut r, header, dir).await
    }

    fn header(kind: u8, len: u64) -> Vec<u8> {
        let mut h = MAGIC.to_vec();
        h.push(VERSION);
        h.push(kind);
        h.extend_from_slice(&len.to_be_bytes());
        h
    }

    #[tokio::test]
    async fn text_roundtrips() {
        let dir = TempDir::new();
        for text in ["hello", "привет 👋\r\nline"] {
            let content = ClipContent::Text(text.to_owned());
            let frame = encode(&content).await;
            assert_eq!(decode(&frame, &dir.0).await.expect("decode"), content);
        }
    }

    #[tokio::test]
    async fn image_roundtrips() {
        let dir = TempDir::new();
        let content = ClipContent::Image(Image {
            width: 3,
            height: 2,
            rgba: (0..24).collect(),
        });
        let frame = encode(&content).await;
        assert_eq!(decode(&frame, &dir.0).await.expect("decode"), content);
    }

    #[tokio::test]
    async fn image_with_wrong_pixel_count_is_refused() {
        let bad = ClipContent::Image(Image {
            width: 3,
            height: 2,
            rgba: vec![0; 23],
        });
        assert!(prepare(&bad).await.is_err());
        // a peer claiming 2^32 x 2^32 pixels in a small frame
        let mut frame = header(KIND_IMAGE, 16);
        frame.extend_from_slice(&u32::MAX.to_be_bytes());
        frame.extend_from_slice(&u32::MAX.to_be_bytes());
        frame.extend_from_slice(&[0; 8]);
        let dir = TempDir::new();
        assert!(matches!(
            decode(&frame, &dir.0).await,
            Err(FrameError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn files_and_folders_roundtrip() {
        let src = TempDir::new();
        let a = src.0.join("a.txt");
        std::fs::write(&a, b"alpha").unwrap();
        let folder = src.0.join("folder");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::write(folder.join("b.bin"), vec![7u8; 100_000]).unwrap();
        std::fs::write(folder.join("sub").join("c"), b"").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", folder.join("link")).unwrap();

        let frame = encode(&ClipContent::Files(vec![a, folder])).await;
        let dst = TempDir::new();
        let got = decode(&frame, &dst.0).await.expect("decode");
        assert_eq!(
            got,
            ClipContent::Files(vec![dst.0.join("a.txt"), dst.0.join("folder")])
        );
        assert_eq!(std::fs::read(dst.0.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(
            std::fs::read(dst.0.join("folder").join("b.bin")).unwrap(),
            vec![7u8; 100_000]
        );
        assert!(dst.0.join("folder").join("sub").join("c").is_file());
        // symlinks are not sent
        assert!(!dst.0.join("folder").join("link").exists());
    }

    #[tokio::test]
    async fn unsafe_local_names_are_renamed_when_sent() {
        let src = TempDir::new();
        // a name Windows cannot create (fine on macOS)
        let odd = src.0.join("CON.txt");
        std::fs::write(&odd, b"x").unwrap();
        let frame = encode(&ClipContent::Files(vec![odd])).await;
        let dst = TempDir::new();
        let got = decode(&frame, &dst.0).await.expect("decode");
        assert_eq!(got, ClipContent::Files(vec![dst.0.join("_CON.txt")]));
    }

    /// Builds a files frame by hand: (type, path, contents for files).
    fn files_frame(entries: &[(u8, &str, Option<&[u8]>)]) -> Vec<u8> {
        let mut body = (entries.len() as u32).to_be_bytes().to_vec();
        for (kind, path, data) in entries {
            body.push(*kind);
            body.extend_from_slice(&(path.len() as u16).to_be_bytes());
            body.extend_from_slice(path.as_bytes());
            if let Some(data) = data {
                body.extend_from_slice(&(data.len() as u64).to_be_bytes());
                body.extend_from_slice(data);
            }
        }
        let mut frame = header(KIND_FILES, body.len() as u64);
        frame.extend_from_slice(&body);
        frame
    }

    #[tokio::test]
    async fn hostile_file_names_are_refused() {
        let parent = TempDir::new();
        for path in [
            "../escape",
            "a/../../escape",
            "..",
            "",
            "a//b",
            "/abs",
            "C:\\Windows\\x",
            "..\\escape",
            "con",
            "NUL.txt",
            "trailing.",
            "nul\0byte",
        ] {
            let dst = parent.0.join("dst");
            std::fs::create_dir_all(&dst).unwrap();
            let frame = files_frame(&[(ENTRY_FILE, path, Some(b"x"))]);
            assert!(decode(&frame, &dst).await.is_err(), "{path:?} was accepted");
            // nothing was created, inside or next to the target directory
            assert_eq!(std::fs::read_dir(&dst).unwrap().count(), 0, "{path:?}");
            assert_eq!(std::fs::read_dir(&parent.0).unwrap().count(), 1, "{path:?}");
        }
    }

    #[tokio::test]
    async fn file_bigger_than_the_frame_is_refused() {
        let mut frame = files_frame(&[(ENTRY_FILE, "a", Some(b"abc"))]);
        // claim a 1 GiB file inside a tiny frame
        let size_at = HEADER_LEN + 4 + 1 + 2 + 1;
        frame[size_at..size_at + 8].copy_from_slice(&(1u64 << 30).to_be_bytes());
        let dst = TempDir::new();
        assert!(matches!(
            decode(&frame, &dst.0).await,
            Err(FrameError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn duplicate_names_are_refused() {
        let frame = files_frame(&[(ENTRY_FILE, "a", Some(b"1")), (ENTRY_FILE, "a", Some(b"2"))]);
        let dst = TempDir::new();
        assert!(decode(&frame, &dst.0).await.is_err());
        assert_eq!(std::fs::read(dst.0.join("a")).unwrap(), b"1");
    }

    #[tokio::test]
    async fn oversized_length_is_refused_before_reading() {
        let dir = TempDir::new();
        for (kind, len) in [
            (KIND_TEXT, 1 << 63),
            (KIND_TEXT, MAX_TEXT + 1),
            (KIND_IMAGE, MAX_IMAGE + 1),
            (KIND_FILES, MAX_FILES + 1),
        ] {
            let frame = header(kind, len);
            assert!(matches!(
                decode(&frame, &dir.0).await,
                Err(FrameError::TooLarge { .. })
            ));
        }
    }

    #[tokio::test]
    async fn malformed_frames_are_rejected() {
        let dir = TempDir::new();
        let mut bad_magic = header(KIND_TEXT, 0);
        bad_magic[0] = b'X';
        assert!(matches!(
            decode(&bad_magic, &dir.0).await,
            Err(FrameError::BadMagic)
        ));
        let mut bad_version = header(KIND_TEXT, 0);
        bad_version[4] = 99;
        assert!(matches!(
            decode(&bad_version, &dir.0).await,
            Err(FrameError::Version(99))
        ));
        assert!(matches!(
            decode(&header(200, 0), &dir.0).await,
            Err(FrameError::Kind(200))
        ));
        let mut not_utf8 = header(KIND_TEXT, 2);
        not_utf8.extend_from_slice(&[0xff, 0xfe]);
        assert!(matches!(
            decode(&not_utf8, &dir.0).await,
            Err(FrameError::Utf8)
        ));
        let mut short = header(KIND_TEXT, 10);
        short.extend_from_slice(b"abc");
        assert!(matches!(
            decode(&short, &dir.0).await,
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn safe_names() {
        assert_eq!(safe_name("photo.jpg").as_deref(), Some("photo.jpg"));
        assert_eq!(safe_name("a:b?c").as_deref(), Some("a_b_c"));
        assert_eq!(safe_name("notes. ").as_deref(), Some("notes__"));
        assert_eq!(safe_name("CON").as_deref(), Some("_CON"));
        assert_eq!(safe_name("lpt1.txt").as_deref(), Some("_lpt1.txt"));
        assert_eq!(safe_name("console").as_deref(), Some("console"));
        assert_eq!(safe_name("COM10").as_deref(), Some("COM10"));
        assert_eq!(safe_name("...").as_deref(), Some("___"));
        assert_eq!(safe_name(".."), None);
        assert_eq!(safe_name(""), None);
        assert_eq!(safe_name(&"x".repeat(256)), None);
        assert_eq!(safe_name("NUL .txt").as_deref(), Some("_NUL .txt"));
        assert_eq!(
            safe_name("invoice\u{202E}fdp.exe").as_deref(),
            Some("invoice_fdp.exe")
        );
        // the "_" prefix must not push a name over the limit
        assert_eq!(safe_name(&format!("CON.{}", "x".repeat(251))), None);
    }

    #[tokio::test]
    async fn same_names_are_numbered_when_sent() {
        let src = TempDir::new();
        for dir in ["one", "two", "three"] {
            std::fs::create_dir(src.0.join(dir)).unwrap();
        }
        std::fs::write(src.0.join("one/README.md"), b"1").unwrap();
        std::fs::write(src.0.join("two/readme.md"), b"2").unwrap();
        std::fs::write(src.0.join("three/a:b"), b"3").unwrap();
        std::fs::write(src.0.join("a_b"), b"4").unwrap();
        let frame = encode(&ClipContent::Files(vec![
            src.0.join("one/README.md"),
            src.0.join("two/readme.md"),
            src.0.join("three/a:b"),
            src.0.join("a_b"),
        ]))
        .await;
        let dst = TempDir::new();
        let got = decode(&frame, &dst.0).await.expect("decode");
        let names = ["README.md", "readme (2).md", "a_b", "a_b (2)"];
        assert_eq!(
            got,
            ClipContent::Files(names.iter().map(|n| dst.0.join(n)).collect())
        );
        assert_eq!(std::fs::read(dst.0.join("readme (2).md")).unwrap(), b"2");
        assert_eq!(std::fs::read(dst.0.join("a_b (2)")).unwrap(), b"4");
    }

    #[tokio::test]
    async fn file_in_a_folder_never_announced_is_refused() {
        let frame = files_frame(&[(ENTRY_FILE, "a/b", Some(b"x"))]);
        let dst = TempDir::new();
        assert!(decode(&frame, &dst.0).await.is_err());
        assert_eq!(std::fs::read_dir(&dst.0).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn empty_text_is_refused() {
        let dir = TempDir::new();
        assert!(decode(&header(KIND_TEXT, 0), &dir.0).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unreadable_files_are_skipped_when_sent() {
        use std::os::unix::fs::PermissionsExt;
        let src = TempDir::new();
        std::fs::write(src.0.join("ok"), b"1").unwrap();
        std::fs::write(src.0.join("locked"), b"2").unwrap();
        std::fs::set_permissions(src.0.join("locked"), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let frame = encode(&ClipContent::Files(vec![
            src.0.join("ok"),
            src.0.join("locked"),
        ]))
        .await;
        let dst = TempDir::new();
        let got = decode(&frame, &dst.0).await.expect("decode");
        assert_eq!(got, ClipContent::Files(vec![dst.0.join("ok")]));
    }
}
