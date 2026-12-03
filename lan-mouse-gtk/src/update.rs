//! boundtree: self-update from GitHub Releases (Windows and macOS).
//!
//! In the background the app asks `releases/latest` of the boundtree
//! repository for a newer version, downloads this platform's archive and its
//! detached `.sig`, and verifies the Ed25519 signature against [`PUBLIC_KEY`]
//! before anything is unpacked. The verified build is then swapped into the
//! install location; the running process keeps its already-open files, so the
//! new version starts on the next launch, or right away via "Restart".
//!
//! The signed message (produced by `scripts/sign-update.sh`) is
//! `boundtree-update\nversion=<v>\nasset=<name>\nsha256=<hex>\n`. Binding the
//! version and asset name means an older signed build, or another platform's
//! archive, cannot be replayed as this update.
//!
//! Set `BOUNDTREE_NO_UPDATE=1` to turn the updater off.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
    thread,
    time::Duration,
};

use adw::prelude::*;
use gtk::glib::{self, clone};
use serde::Deserialize;
use thiserror::Error;

use crate::window::Window;

const REPO: &str = "lanceqqe/boundtree";

/// Public half of the release signing key (Ed25519, raw 32 bytes).
const PUBLIC_KEY: [u8; 32] = [
    0x80, 0xf4, 0xb5, 0x6e, 0xa2, 0x9a, 0x95, 0x98, 0x79, 0x22, 0x43, 0xa8, 0x7f, 0x38, 0x2a, 0x7c,
    0xd9, 0x9b, 0x29, 0x25, 0x5a, 0xf2, 0x59, 0x87, 0xbf, 0xd9, 0x12, 0xf8, 0x42, 0x72, 0xf5, 0x92,
];

const FIRST_CHECK_DELAY: Duration = Duration::from_secs(15);
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const MAX_METADATA_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const SIGNATURE_LEN: usize = 64;
/// Suffix of files replaced by an update; removed on the next start.
const BACKUP_SUFFIX: &str = ".old-update";
/// Present in the Windows install dir while files are being swapped. Found on
/// start it means a swap was interrupted, so the backups are restored.
const SWAP_MARKER: &str = ".update-in-progress";
/// Suffix of new files moved aside by a rollback; removed on the next start.
const DISCARD_SUFFIX: &str = ".discard-update";

#[cfg(windows)]
const ASSET: &str = "boundtree-windows-x86_64.zip";
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const ASSET: &str = "boundtree-macos-arm64.zip";
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const ASSET: &str = "boundtree-macos-intel.zip";

/// Where this copy is installed, resolved once at startup (before an update
/// renames the running files away).
static INSTALL: OnceLock<Option<Install>> = OnceLock::new();

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("network: {0}")]
    Http(#[from] ureq::Error),
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("bad release metadata: {0}")]
    Metadata(String),
    #[error("update signature does not verify")]
    BadSignature,
    #[error("unpacking the update failed: {0}")]
    Unpack(String),
}

#[derive(Debug, Clone)]
struct Install {
    /// Windows: the directory holding boundtree.exe and the GTK DLLs.
    /// macOS: the `boundtree.app` bundle.
    root: PathBuf,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, PartialEq)]
struct Available {
    version: semver::Version,
    archive_url: String,
    signature_url: String,
}

/// Start the background updater and show a "Restart" toast once a new
/// version has been installed.
pub(crate) fn start(app: &adw::Application, window: &Window, app_version: &str) {
    let install = INSTALL.get_or_init(detect_install).clone();
    let Some(install) = install else {
        log::info!("updater: not running from an installed build, auto-update off");
        return;
    };
    // cleanup touches the disk, keep it off the GTK thread
    let root = install.root.clone();
    let _ = thread::Builder::new()
        .name("updater-cleanup".into())
        .spawn(move || remove_backups(&root));
    if env::var_os("BOUNDTREE_NO_UPDATE").is_some() {
        log::info!("updater: disabled by BOUNDTREE_NO_UPDATE");
        return;
    }
    let current = match semver::Version::parse(app_version) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("updater: bad app version {app_version:?}: {e}");
            return;
        }
    };

    let (tx, rx) = async_channel::bounded::<semver::Version>(1);
    let spawned = thread::Builder::new()
        .name("updater".into())
        .spawn(move || {
            thread::sleep(FIRST_CHECK_DELAY);
            // a version whose archive was bad (signature, unpacking) is not
            // downloaded again; network and disk errors are retried
            let mut failed: Option<semver::Version> = None;
            loop {
                match check_and_install(&install, &current, failed.as_ref()) {
                    Ok(Some(version)) => {
                        let _ = tx.send_blocking(version);
                        return;
                    }
                    Ok(None) => log::debug!("updater: up to date ({current})"),
                    Err((e, version)) => {
                        log::warn!("updater: {e}");
                        if matches!(e, UpdateError::BadSignature | UpdateError::Unpack(_)) {
                            failed = version;
                        }
                    }
                }
                thread::sleep(CHECK_INTERVAL);
            }
        });
    if let Err(e) = spawned {
        log::warn!("updater: could not start: {e}");
        return;
    }

    glib::spawn_future_local(clone!(
        #[weak]
        app,
        #[weak]
        window,
        async move {
            let Ok(version) = rx.recv().await else {
                return;
            };
            // an app action instead of `button-clicked`, which needs libadwaita 1.2
            let action = gtk::gio::SimpleAction::new("update-restart", None);
            action.connect_activate(clone!(
                #[weak]
                app,
                move |_, _| restart(&app)
            ));
            app.add_action(&action);
            let toast = adw::Toast::builder()
                .title(format!("boundtree {version} installed"))
                .button_label("Restart")
                .action_name("app.update-restart")
                .timeout(0)
                .build();
            window.add_toast(toast);
        }
    ));
}

/// One update round: returns the installed version if there was a newer one.
/// On error, also returns the version whose download/verify/install failed,
/// so the caller can skip it instead of re-downloading it every round.
fn check_and_install(
    install: &Install,
    current: &semver::Version,
    skip: Option<&semver::Version>,
) -> Result<Option<semver::Version>, (UpdateError, Option<semver::Version>)> {
    let agent = agent();
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let metadata = fetch(&agent, &url, MAX_METADATA_BYTES).map_err(|e| (e, None))?;
    let release: Release = serde_json::from_slice(&metadata)
        .map_err(|e| (UpdateError::Metadata(format!("release json: {e}")), None))?;
    let Some(available) = pick_update(release, current).map_err(|e| (e, None))? else {
        return Ok(None);
    };
    if skip == Some(&available.version) {
        return Ok(None);
    }
    let version = available.version.clone();
    download_and_install(install, &agent, available).map_err(|e| (e, Some(version.clone())))?;
    log::info!("updater: boundtree {version} installed");
    Ok(Some(version))
}

fn download_and_install(
    install: &Install,
    agent: &ureq::Agent,
    available: Available,
) -> Result<(), UpdateError> {
    log::info!("updater: downloading boundtree {}", available.version);
    // the tiny signature first: a release without a valid one costs no big download
    let signature = fetch(agent, &available.signature_url, SIGNATURE_LEN as u64)?;
    if signature.len() != SIGNATURE_LEN {
        return Err(UpdateError::BadSignature);
    }
    let archive = fetch(agent, &available.archive_url, MAX_ARCHIVE_BYTES)?;
    let message = signed_message(&available.version, ASSET, &archive);
    verify(&PUBLIC_KEY, message.as_bytes(), &signature)?;
    log::info!("updater: signature ok, installing {}", available.version);
    install_archive(install, &archive)
}

fn agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .user_agent("boundtree-updater")
        .timeout_global(Some(Duration::from_secs(15 * 60)))
        .build();
    ureq::Agent::new_with_config(config)
}

fn fetch(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>, UpdateError> {
    let mut response = agent
        .get(url)
        .header(
            "Accept",
            "application/vnd.github+json, application/octet-stream",
        )
        .call()?;
    // ureq rejects a body of exactly `limit` bytes, so allow one more and
    // check the real bound here (the signature is exactly 64 bytes)
    let body = response
        .body_mut()
        .with_config()
        .limit(limit + 1)
        .read_to_vec()?;
    if body.len() as u64 > limit {
        return Err(UpdateError::Metadata(format!(
            "{url} is larger than {limit} bytes"
        )));
    }
    Ok(body)
}

/// Pick this platform's archive out of the latest release, if it is newer.
fn pick_update(
    release: Release,
    current: &semver::Version,
) -> Result<Option<Available>, UpdateError> {
    if release.draft || release.prerelease {
        return Ok(None);
    }
    let tag = release
        .tag_name
        .strip_prefix('v')
        .unwrap_or(&release.tag_name);
    let version = semver::Version::parse(tag)
        .map_err(|e| UpdateError::Metadata(format!("tag {:?}: {e}", release.tag_name)))?;
    // precedence ignores build metadata: `0.1.0+x` is not newer than `0.1.0`
    if !version.pre.is_empty() || version.cmp_precedence(current) != std::cmp::Ordering::Greater {
        return Ok(None);
    }

    let url_of = |name: &str| -> Result<String, UpdateError> {
        let asset = release
            .assets
            .iter()
            .find(|a| a.name == name)
            .ok_or_else(|| UpdateError::Metadata(format!("release {version} has no {name}")))?;
        // defense in depth: only ever download from this repository's releases
        let url = &asset.browser_download_url;
        let prefix = format!("https://github.com/{REPO}/releases/download/");
        if !url.starts_with(&prefix) || url.contains("..") || url.contains(['?', '#', '\\']) {
            let shown: String = url.chars().take(200).collect();
            return Err(UpdateError::Metadata(format!(
                "unexpected download url {shown:?}"
            )));
        }
        Ok(asset.browser_download_url.clone())
    };
    Ok(Some(Available {
        archive_url: url_of(ASSET)?,
        signature_url: url_of(&format!("{ASSET}.sig"))?,
        version,
    }))
}

fn signed_message(version: &semver::Version, asset: &str, archive: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, archive);
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("boundtree-update\nversion={version}\nasset={asset}\nsha256={hex}\n")
}

fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), UpdateError> {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
        .verify(message, signature)
        .map_err(|_| UpdateError::BadSignature)
}

/// Unpack a verified archive next to the install and swap it in.
fn install_archive(install: &Install, archive: &[u8]) -> Result<(), UpdateError> {
    let parent = install
        .root
        .parent()
        .ok_or_else(|| UpdateError::Unpack("install location has no parent".into()))?;
    // a sibling of the install, so the final renames stay on one volume
    let staging = parent.join(".boundtree-update");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    let result = unpack_and_swap(install, archive, &staging);
    let _ = fs::remove_dir_all(&staging);
    result
}

#[cfg(windows)]
fn unpack_and_swap(install: &Install, archive: &[u8], staging: &Path) -> Result<(), UpdateError> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let zip = staging.join("update.zip");
    let unpacked = staging.join("new");
    fs::write(&zip, archive)?;
    fs::create_dir_all(&unpacked)?;
    // bsdtar ships with Windows 10 1803+ and unpacks zip; it refuses `..` paths.
    let system_root = env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let tar = Path::new(&system_root).join("System32").join("tar.exe");
    run(Command::new(tar)
        .arg("-xf")
        .arg(&zip)
        .arg("-C")
        .arg(&unpacked)
        .creation_flags(CREATE_NO_WINDOW))?;
    if !unpacked.join("boundtree.exe").is_file() {
        return Err(UpdateError::Unpack("archive has no boundtree.exe".into()));
    }
    swap_files(&unpacked, &install.root)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn unpack_and_swap(install: &Install, archive: &[u8], staging: &Path) -> Result<(), UpdateError> {
    let zip = staging.join("update.zip");
    let unpacked = staging.join("new");
    fs::write(&zip, archive)?;
    run(Command::new("/usr/bin/ditto")
        .args(["-x", "-k"])
        .arg(&zip)
        .arg(&unpacked))?;
    let app = unpacked.join("boundtree.app");
    if !app.join("Contents/MacOS/boundtree").is_file() {
        return Err(UpdateError::Unpack("archive has no boundtree.app".into()));
    }
    run(Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&app))?;
    swap_bundle(&app, &install.root)?;
    Ok(())
}

fn run(command: &mut Command) -> Result<(), UpdateError> {
    let output = command.output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(UpdateError::Unpack(format!(
            "{:?} failed: {}",
            command.get_program(),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Move every file of `new_root` into `install`. Existing files, including
/// the running exe and loaded DLLs (which Windows lets us rename but not
/// overwrite), are first renamed to `*.old-update`. On error everything done
/// so far is rolled back.
#[cfg_attr(not(windows), allow(dead_code))]
fn swap_files(new_root: &Path, install: &Path) -> io::Result<()> {
    let mut files = Vec::new();
    collect_files(new_root, Path::new(""), &mut files)?;
    files.sort();
    let marker = install.join(SWAP_MARKER);
    // an earlier swap could not be rolled back completely: its backups are
    // the only copies of the old files, so leave them to the startup cleanup
    if marker.exists() {
        return Err(io::Error::other(
            "unfinished update rollback, restart first",
        ));
    }
    fs::write(&marker, b"")?;
    let mut done: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for relative in files {
        let dest = install.join(&relative);
        let step = (|| {
            if let Some(dir) = dest.parent() {
                fs::create_dir_all(dir)?;
            }
            let backup = if dest.exists() {
                let backup = with_suffix(&dest, BACKUP_SUFFIX);
                let _ = fs::remove_file(&backup);
                fs::rename(&dest, &backup)?;
                Some(backup)
            } else {
                None
            };
            done.push((dest.clone(), backup));
            fs::rename(new_root.join(&relative), &dest)
        })();
        if let Err(e) = step {
            let mut restored_all = true;
            for (dest, backup) in done.iter().rev() {
                restored_all &= restore(dest, backup.as_deref());
            }
            // a failed restore keeps the marker: the next start retries
            // from the backups instead of deleting them
            if restored_all {
                let _ = fs::remove_file(&marker);
            }
            return Err(e);
        }
    }
    // the swap itself succeeded: a stale marker would make the next start
    // roll back a good update, but failing here would be worse
    if let Err(e) = fs::remove_file(&marker) {
        log::warn!("could not remove {}: {e}", marker.display());
    }
    Ok(())
}

/// Undo one file of an update: drop the new file, put the backup back.
/// A new file that is in use (the running exe, a loaded DLL) cannot be
/// deleted on Windows but can be renamed away, so that is the fallback.
fn restore(dest: &Path, backup: Option<&Path>) -> bool {
    if dest.exists() && fs::remove_file(dest).is_err() {
        if let Err(e) = fs::rename(dest, with_suffix(dest, DISCARD_SUFFIX)) {
            log::error!("updater: rollback could not move {dest:?} away: {e}");
            return false;
        }
    }
    if let Some(backup) = backup {
        if let Err(e) = fs::rename(backup, dest) {
            log::error!("updater: rollback could not restore {dest:?}: {e}");
            return false;
        }
    }
    true
}

/// Replace the `.app` bundle at `bundle` with `new_app`, restoring the old
/// one if the swap fails. Running code keeps its mapped files.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn swap_bundle(new_app: &Path, bundle: &Path) -> io::Result<()> {
    let backup = with_suffix(bundle, BACKUP_SUFFIX);
    let _ = fs::remove_dir_all(&backup);
    fs::rename(bundle, &backup)?;
    if let Err(e) = fs::rename(new_app, bundle) {
        if let Err(restore) = fs::rename(&backup, bundle) {
            log::error!("updater: could not restore {bundle:?} from {backup:?}: {restore}");
        }
        return Err(e);
    }
    let _ = fs::remove_dir_all(&backup);
    Ok(())
}

fn collect_files(base: &Path, relative: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(base.join(relative))? {
        let entry = entry?;
        let path = relative.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect_files(base, &path, out)?;
        } else if kind.is_file() {
            out.push(path);
        }
        // symlinks are skipped: the Windows archive has none
    }
    Ok(())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(suffix);
    path.with_file_name(name)
}

/// Delete what a previous update renamed away (best effort: files still held
/// by an old process are retried on the next start).
fn remove_backups(root: &Path) {
    let backup = with_suffix(root, BACKUP_SUFFIX);
    if backup.is_dir() {
        let _ = fs::remove_dir_all(&backup);
    }
    if cfg!(windows) {
        remove_backups_windows(root);
    }
    // a macOS bundle is swapped whole, nothing inside to clean
}

fn remove_backups_windows(root: &Path) {
    let mut files = Vec::new();
    if collect_files(root, Path::new(""), &mut files).is_err() {
        return;
    }
    // an interrupted swap leaves a mix of old and new files: restore the old
    let interrupted = root.join(SWAP_MARKER).exists();
    let mut restored_all = true;
    for file in files {
        let path = root.join(&file);
        let Some(path_str) = path.to_str() else {
            continue;
        };
        if path_str.ends_with(DISCARD_SUFFIX) {
            let _ = fs::remove_file(&path);
            continue;
        }
        let Some(original) = path_str.strip_suffix(BACKUP_SUFFIX).map(PathBuf::from) else {
            continue;
        };
        if interrupted {
            log::warn!("updater: restoring {original:?} after an interrupted update");
            restored_all &= restore(&original, Some(&path));
        } else {
            let _ = fs::remove_file(&path);
        }
    }
    // keep the marker until every file is back, so the next start retries
    if interrupted && restored_all {
        let _ = fs::remove_file(root.join(SWAP_MARKER));
    }
}

/// Only self-update a packaged install, never a `cargo run` build.
fn detect_install() -> Option<Install> {
    if cfg!(debug_assertions) {
        return None;
    }
    let exe = env::current_exe().ok()?;
    #[cfg(windows)]
    {
        let dir = exe.parent()?;
        let bundled_gtk = ["gtk-4-1.dll", "libgtk-4-1.dll"]
            .iter()
            .any(|dll| dir.join(dll).is_file());
        bundled_gtk.then(|| Install {
            root: dir.to_owned(),
        })
    }
    #[cfg(target_os = "macos")]
    {
        let bundle = exe.parent()?.parent()?.parent()?;
        (bundle.extension()? == "app").then(|| Install {
            root: bundle.to_owned(),
        })
    }
}

/// Start the freshly installed version and quit this one.
fn restart(app: &adw::Application) {
    #[cfg(target_os = "macos")]
    let relaunched = crate::macos_privacy::relaunch_bundle();
    #[cfg(windows)]
    let relaunched = INSTALL
        .get()
        .and_then(Option::as_ref)
        .ok_or_else(|| io::Error::other("install location unknown"))
        .and_then(|install| {
            // `main` waits for this process to exit (and to stop its daemon)
            // before the new instance starts its own.
            Command::new(install.root.join("boundtree.exe"))
                .env("BOUNDTREE_WAIT_PID", std::process::id().to_string())
                .spawn()
                .map(drop)
        });
    match relaunched {
        Ok(()) => app.quit(),
        Err(e) => log::warn!("updater: restart failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;

    fn release(tag: &str, assets: &[&str]) -> Release {
        Release {
            tag_name: tag.into(),
            draft: false,
            prerelease: false,
            assets: assets
                .iter()
                .map(|name| Asset {
                    name: (*name).into(),
                    browser_download_url: format!(
                        "https://github.com/{REPO}/releases/download/{tag}/{name}"
                    ),
                })
                .collect(),
        }
    }

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    #[test]
    fn picks_newer_release_with_signature() {
        let sig = format!("{ASSET}.sig");
        let got = pick_update(release("v0.2.0", &[ASSET, &sig]), &v("0.1.0"))
            .unwrap()
            .unwrap();
        assert_eq!(got.version, v("0.2.0"));
        assert!(got.archive_url.ends_with(ASSET));
        assert!(got.signature_url.ends_with(".sig"));
    }

    #[test]
    fn ignores_same_older_and_prerelease() {
        let sig = format!("{ASSET}.sig");
        let assets = [ASSET, sig.as_str()];
        assert!(
            pick_update(release("v0.1.0", &assets), &v("0.1.0"))
                .unwrap()
                .is_none()
        );
        assert!(
            pick_update(release("v0.0.9", &assets), &v("0.1.0"))
                .unwrap()
                .is_none()
        );
        assert!(
            pick_update(release("v0.2.0-rc1", &assets), &v("0.1.0"))
                .unwrap()
                .is_none()
        );
        assert!(
            pick_update(release("v0.1.0+build1", &assets), &v("0.1.0"))
                .unwrap()
                .is_none()
        );
        let mut pre = release("v0.2.0", &assets);
        pre.prerelease = true;
        assert!(pick_update(pre, &v("0.1.0")).unwrap().is_none());
    }

    #[test]
    fn rejects_missing_signature_and_foreign_urls() {
        assert!(pick_update(release("v0.2.0", &[ASSET]), &v("0.1.0")).is_err());
        let sig = format!("{ASSET}.sig");
        let mut foreign = release("v0.2.0", &[ASSET, &sig]);
        foreign.assets[0].browser_download_url = format!("https://evil.example/{ASSET}");
        assert!(pick_update(foreign, &v("0.1.0")).is_err());
        assert!(pick_update(release("main-abc123", &[ASSET, &sig]), &v("0.1.0")).is_err());
        let mut traversal = release("v0.2.0", &[ASSET, &sig]);
        traversal.assets[0].browser_download_url =
            format!("https://github.com/{REPO}/releases/download/../../other/{ASSET}");
        assert!(pick_update(traversal, &v("0.1.0")).is_err());
    }

    #[test]
    fn signature_binds_archive_version_and_asset() {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public = key.public_key().as_ref();
        let message = signed_message(&v("0.2.0"), ASSET, b"archive");
        let signature = key.sign(message.as_bytes());
        assert!(verify(public, message.as_bytes(), signature.as_ref()).is_ok());

        for tampered in [
            signed_message(&v("0.2.0"), ASSET, b"archivE"),
            signed_message(&v("0.3.0"), ASSET, b"archive"),
            signed_message(&v("0.2.0"), "other.zip", b"archive"),
        ] {
            assert!(verify(public, tampered.as_bytes(), signature.as_ref()).is_err());
        }
        // a signature by any other key never passes the release key
        assert!(verify(&PUBLIC_KEY, message.as_bytes(), signature.as_ref()).is_err());
    }

    /// Signed with the real release key by `scripts/sign-update.sh 0.0.0`
    /// over a file `test-asset.zip` containing `hello`: proves the script's
    /// message format and the embedded public key match this code.
    #[test]
    fn release_key_verifies_script_signature() {
        const FIXTURE_SIG: [u8; 64] = [
            0xa1, 0x8c, 0x56, 0xcf, 0x5a, 0x72, 0xcc, 0x59, 0x49, 0xa9, 0xc7, 0xa1, 0xd7, 0xf2,
            0x05, 0xd8, 0x34, 0x7b, 0x40, 0x0b, 0x1a, 0xb5, 0x4c, 0x28, 0x4e, 0x84, 0x83, 0x0f,
            0xcd, 0x35, 0x9d, 0x1f, 0x0a, 0x30, 0x1c, 0x7e, 0x1e, 0xbd, 0x34, 0xfb, 0x71, 0xa9,
            0x07, 0x7b, 0x4e, 0xfc, 0xa5, 0xe0, 0xcc, 0x73, 0x55, 0xec, 0xac, 0xe4, 0x37, 0x19,
            0x6c, 0x72, 0x25, 0x90, 0x7d, 0x8e, 0x72, 0x03,
        ];
        let message = signed_message(&v("0.0.0"), "test-asset.zip", b"hello");
        assert!(verify(&PUBLIC_KEY, message.as_bytes(), &FIXTURE_SIG).is_ok());
        let wrong = signed_message(&v("0.0.0"), "test-asset.zip", b"hellO");
        assert!(verify(&PUBLIC_KEY, wrong.as_bytes(), &FIXTURE_SIG).is_err());
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "boundtree-update-test-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn swap_files_replaces_and_keeps_backups() {
        let base = temp_dir("swap");
        let (new, install) = (base.join("new"), base.join("install"));
        fs::create_dir_all(new.join("lib")).unwrap();
        fs::create_dir_all(&install).unwrap();
        fs::write(new.join("boundtree.exe"), "new").unwrap();
        fs::write(new.join("lib/extra.dll"), "extra").unwrap();
        fs::write(install.join("boundtree.exe"), "old").unwrap();
        fs::write(install.join("keep.txt"), "keep").unwrap();

        swap_files(&new, &install).unwrap();
        assert_eq!(
            fs::read_to_string(install.join("boundtree.exe")).unwrap(),
            "new"
        );
        assert_eq!(
            fs::read_to_string(install.join("lib/extra.dll")).unwrap(),
            "extra"
        );
        assert_eq!(
            fs::read_to_string(install.join("keep.txt")).unwrap(),
            "keep"
        );
        let backup = install.join(format!("boundtree.exe{BACKUP_SUFFIX}"));
        assert_eq!(fs::read_to_string(&backup).unwrap(), "old");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn swap_files_rolls_back_on_error() {
        let base = temp_dir("rollback");
        let (new, install) = (base.join("new"), base.join("install"));
        fs::create_dir_all(new.join("sub")).unwrap();
        fs::create_dir_all(&install).unwrap();
        fs::write(new.join("a.exe"), "new").unwrap();
        fs::write(new.join("sub/x.dll"), "new").unwrap();
        fs::write(install.join("a.exe"), "old").unwrap();
        // a file where the update needs a directory: `sub/x.dll` must fail
        // after `a.exe` (sorted first) was already swapped
        fs::write(install.join("sub"), "file").unwrap();

        assert!(swap_files(&new, &install).is_err());
        assert_eq!(fs::read_to_string(install.join("a.exe")).unwrap(), "old");
        assert!(!install.join(format!("a.exe{BACKUP_SUFFIX}")).exists());
        let _ = fs::remove_dir_all(&base);
    }

    /// A rollback that could not restore everything leaves its marker and
    /// backups; a retry must not overwrite those backups.
    #[test]
    fn swap_refuses_while_rollback_is_pending() {
        let base = temp_dir("pending");
        let (new, install) = (base.join("new"), base.join("install"));
        fs::create_dir_all(&new).unwrap();
        fs::create_dir_all(&install).unwrap();
        fs::write(new.join("a.exe"), "new2").unwrap();
        fs::write(install.join("a.exe"), "new1").unwrap();
        let backup = install.join(format!("a.exe{BACKUP_SUFFIX}"));
        fs::write(&backup, "old").unwrap();
        fs::write(install.join(SWAP_MARKER), "").unwrap();

        assert!(swap_files(&new, &install).is_err());
        assert_eq!(fs::read_to_string(&backup).unwrap(), "old");
        assert!(install.join(SWAP_MARKER).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn interrupted_swap_is_rolled_back_on_start() {
        let base = temp_dir("interrupted");
        fs::write(base.join("boundtree.exe"), "new").unwrap();
        fs::write(base.join(format!("boundtree.exe{BACKUP_SUFFIX}")), "old").unwrap();
        fs::write(base.join(SWAP_MARKER), "").unwrap();
        remove_backups_windows(&base);
        assert_eq!(
            fs::read_to_string(base.join("boundtree.exe")).unwrap(),
            "old"
        );
        assert!(!base.join(SWAP_MARKER).exists());
        let _ = fs::remove_dir_all(&base);
    }

    /// Regression: ureq refuses a body of exactly `limit` bytes, which broke
    /// downloading the 64-byte signature.
    #[test]
    fn fetch_accepts_body_of_exactly_limit_bytes() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                let body = [7u8; SIGNATURE_LEN];
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        let agent = ureq::Agent::new_with_defaults(); // plain http for the local test
        let url = format!("http://{addr}/sig");
        let body = fetch(&agent, &url, SIGNATURE_LEN as u64).unwrap();
        assert_eq!(body.len(), SIGNATURE_LEN);
        assert!(fetch(&agent, &url, SIGNATURE_LEN as u64 - 1).is_err());
    }

    #[test]
    fn swap_bundle_replaces_app() {
        let base = temp_dir("bundle");
        let (new, bundle) = (base.join("new/boundtree.app"), base.join("boundtree.app"));
        fs::create_dir_all(&new).unwrap();
        fs::create_dir_all(&bundle).unwrap();
        fs::write(new.join("v"), "2").unwrap();
        fs::write(bundle.join("v"), "1").unwrap();
        swap_bundle(&new, &bundle).unwrap();
        assert_eq!(fs::read_to_string(bundle.join("v")).unwrap(), "2");
        assert!(!with_suffix(&bundle, BACKUP_SUFFIX).exists());
        let _ = fs::remove_dir_all(&base);
    }
}
