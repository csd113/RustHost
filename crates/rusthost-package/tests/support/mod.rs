//! Shared fixtures for application and plugin package tests.

use std::{
    error::Error,
    fs,
    io::{Cursor, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use rusthost_package::{
    container::sums::{Sums, sha256},
    pack::SigningKey,
};
use zip::{ZipWriter, write::SimpleFileOptions};

/// A folder that is removed again.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> std::io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(root)?;
        let path = root.join(format!(
            "rusthost-package-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    pub fn write(&self, name: &str, content: impl AsRef<[u8]>) -> std::io::Result<PathBuf> {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, content)?;
        Ok(path)
    }

    pub fn key(&self, name: &str) -> Result<SigningKey, Box<dyn Error>> {
        let pair =
            minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)?;
        let path = self.write(name, pair.sk.to_box(None)?.into_string())?;
        Ok(SigningKey::load(&path, None)?)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub type Files = Vec<(String, Vec<u8>)>;

pub fn add_sums(files: &mut Files) {
    let mut sums = Sums::default();
    for (name, content) in files.iter() {
        sums.insert(name.clone(), sha256(content));
    }
    files.push(("package.sums".to_owned(), sums.render().into_bytes()));
}

pub fn archive(files: &Files, link: Option<&str>) -> Result<Vec<u8>, Box<dyn Error>> {
    let options = SimpleFileOptions::default();
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in files {
        archive.start_file(name.as_str(), options)?;
        archive.write_all(content)?;
    }
    if let Some(name) = link {
        archive.add_symlink(name, "/etc/passwd", options)?;
    }
    Ok(archive.finish()?.into_inner())
}
