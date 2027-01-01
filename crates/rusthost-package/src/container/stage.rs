//! An invocation owns one private, exclusively created directory on the
//! destination filesystem. Only its own output and the empty parent may go.

use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

use ring::rand::{SecureRandom as _, SystemRandom};

use super::{
    sums::hex,
    tree::{Identity, Tree},
};

pub struct Stage {
    // Close the file before the directory is reclaimed on Windows.
    output: File,
    path: PathBuf,
    folder: Folder,
}

struct Folder {
    path: PathBuf,
    directory: Option<Tree>,
}

impl Stage {
    pub fn new(destination: &Path) -> io::Result<Self> {
        let parent = destination
            .parent()
            .ok_or_else(|| io::Error::other("a package needs a parent directory"))?;
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_error| io::Error::other("no random numbers for staging"))?;
        let folder = parent.join(format!(".rusthost-build-{}", hex(&nonce)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            fs::DirBuilder::new().mode(0o700).create(&folder)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&folder)?;
        let directory = Tree::open(&folder)?;
        let path = folder.join("archive");
        // Arm cleanup only for a directory we created and still hold.
        let folder = Folder {
            path: folder,
            directory: Some(directory),
        };
        let mut options = File::options();
        options.write(true).read(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let output = options.open(&path)?;
        Ok(Self {
            output,
            path,
            folder,
        })
    }

    pub fn file(&self) -> io::Result<File> {
        self.output.try_clone()
    }

    #[cfg(feature = "pack")]
    pub fn written(destination: &Path, bytes: &[u8]) -> io::Result<Self> {
        use std::io::Write as _;
        let mut stage = Self::new(destination)?;
        stage.output.write_all(bytes)?;
        stage.output.sync_all()?;
        Ok(stage)
    }

    fn check_identity(&self, file: &File) -> io::Result<()> {
        if Identity::of(&self.output)? != Identity::of(file)? {
            return Err(io::Error::other("package staging was replaced"));
        }
        Ok(())
    }

    fn verify(&self) -> io::Result<()> {
        self.check_identity(&self.folder.owned()?.file(Path::new("archive"))?)
    }

    /// A returned application package keeps the verifying handle alive.
    /// A clone of the writer would block the signer's deny-write open.
    #[cfg(windows)]
    pub fn read_only(mut self) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt as _;

        // Keep the object pinned across closing the writer and opening the
        // strict reader. The intermediate handle needs only metadata access.
        let pin = File::options()
            .access_mode(0)
            .custom_flags(0x0020_0000) // FILE_FLAG_OPEN_REPARSE_POINT
            .open(&self.path)?;
        self.check_identity(&pin)?;
        self.output = pin;
        let reader = super::tree::open_regular(&self.path)?;
        self.check_identity(&reader)?;
        self.output = reader;
        Ok(self)
    }

    /// Verification used the same open file. Never delete a destination
    /// to work around a failed atomic replacement.
    pub fn publish(&self, destination: &Path) -> io::Result<()> {
        self.verify()?;
        // Packages, catalogues and their detached signatures are distributed
        // files. Keep the staging directory private through the atomic rename.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            self.output
                .set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        fs::rename(&self.path, destination)
    }

    /// The catalogue itself is the commit point. Keep the original signature
    /// until both outputs are in place. A failed rollback leaves that file
    /// intact in the private directory, which Drop never empties recursively.
    #[cfg(feature = "pack")]
    pub fn publish_pair(
        &self,
        catalogue: &Path,
        signature: &Self,
        sidecar: &Path,
        previous: Option<&Identity>,
    ) -> io::Result<()> {
        self.verify()?;
        signature.verify()?;
        let backup = signature.folder.path.join("previous");
        let verify_backup = |before: &Identity| -> io::Result<()> {
            let saved = signature.folder.owned()?.file(Path::new("previous"))?;
            if Identity::of(&saved)? != *before {
                return Err(io::Error::other(
                    "the saved signature changed during publication",
                ));
            }
            Ok(())
        };
        if let Some(before) = previous {
            require_vacant(&backup)?;
            fs::rename(sidecar, &backup)?;
            verify_backup(before)?;
        }
        if let Err(error) = signature.publish(sidecar) {
            if let Some(before) = previous {
                verify_backup(before)?;
                require_vacant(sidecar)?;
                fs::rename(&backup, sidecar)?;
            }
            return Err(error);
        }
        if let Err(error) = self.publish(catalogue) {
            let name = sidecar
                .file_name()
                .ok_or_else(|| io::Error::other("missing signature name"))?;
            let parent = sidecar
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let actual = Identity::of(&Tree::open(parent)?.file(Path::new(name))?)?;
            if actual != Identity::of(&signature.output)? {
                return Err(io::Error::other("signature replaced during publication"));
            }
            if let Some(before) = previous {
                verify_backup(before)?;
                fs::rename(&backup, sidecar)?;
            } else {
                fs::remove_file(sidecar)?;
            }
            return Err(error);
        }
        if let Some(before) = previous {
            verify_backup(before)?;
            fs::remove_file(backup)?;
        }
        Ok(())
    }
}

#[cfg(feature = "pack")]
fn require_vacant(path: &Path) -> io::Result<()> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "unexpected file during catalogue publication",
        )),
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if self.verify().is_ok() {
            drop(fs::remove_file(&self.path));
        }
    }
}

impl Folder {
    fn owned(&self) -> io::Result<Tree> {
        let current = Tree::open(&self.path)?;
        if let Some(pin) = &self.directory
            && pin.identity()? == current.identity()?
        {
            return Ok(current);
        }
        Err(io::Error::other("staging directory was replaced"))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        if self.owned().is_ok() {
            drop(self.directory.take());
            drop(fs::remove_dir(&self.path));
        }
    }
}
