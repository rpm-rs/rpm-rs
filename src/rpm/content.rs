//! Access and extract RPM package payload contents (files, directories, symlinks).

use std::{
    collections::HashMap,
    fs, io,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use crate::{constants::*, decompress_stream, errors::*};

use super::headers::*;
use super::package::{Package, PackageMetadata};
use super::payload;

/// The RPM identity shared by members of one hardlink set.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct HardlinkIdentity {
    device: u32,
    inode: u32,
}

/// Header and payload information derived from one package's file metadata.
struct PayloadLayout<'a> {
    file_entries: Vec<FileEntry<'a>>,
    ghosts: Vec<usize>,
    identities: Vec<Option<HardlinkIdentity>>,
    payload_sizes: Vec<u64>,
    payload_presence: Vec<bool>,
    hardlink_content_indices: HashMap<HardlinkIdentity, usize>,
}

impl<'a> PayloadLayout<'a> {
    /// Build the file layout used to interpret payload records.
    fn new(metadata: &PackageMetadata, file_entries: Vec<FileEntry<'a>>) -> Self {
        let devices = metadata
            .header
            .get_entry_data_as_u32_array(IndexTag::RPMTAG_FILEDEVICES)
            .unwrap_or_default();
        let inodes = metadata
            .header
            .get_entry_data_as_u32_array(IndexTag::RPMTAG_FILEINODES)
            .unwrap_or_default();
        let identities = file_entries
            .iter()
            .enumerate()
            .map(|(index, _)| {
                devices
                    .get(index)
                    .copied()
                    .zip(inodes.get(index).copied())
                    .map(|(device, inode)| HardlinkIdentity { device, inode })
            })
            .collect::<Vec<_>>();

        Self::from_identities(file_entries, identities)
    }

    /// Build a file layout from identities already aligned with the file entries.
    fn from_identities(
        file_entries: Vec<FileEntry<'a>>,
        identities: Vec<Option<HardlinkIdentity>>,
    ) -> Self {
        let ghosts = file_entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| entry.flags.contains(FileFlags::GHOST).then_some(index))
            .collect();

        let mut payload_sizes = file_entries
            .iter()
            .map(|entry| entry.size())
            .collect::<Vec<_>>();
        let mut payload_presence = vec![true; file_entries.len()];
        for &index in &ghosts {
            // A ghost can have a nonzero header size but has no payload bytes.
            payload_sizes[index] = 0;
            payload_presence[index] = false;
        }
        let mut hardlink_content_indices = HashMap::new();
        for (identity, indexes) in hardlink_groups(&file_entries, &identities) {
            let content_index = *indexes.last().expect("hardlink group is not empty");
            hardlink_content_indices.insert(identity, content_index);
            for index in indexes {
                if index != content_index {
                    payload_sizes[index] = 0;
                    payload_presence[index] = false;
                }
            }
        }

        Self {
            file_entries,
            ghosts,
            identities,
            payload_sizes,
            payload_presence,
            hardlink_content_indices,
        }
    }

    /// Map each package path to its RPM hardlink identity.
    fn identities_by_path(&self) -> HashMap<PathBuf, HardlinkIdentity> {
        self.file_entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                self.identities
                    .get(index)
                    .copied()
                    .flatten()
                    .map(|identity| (entry.path(), identity))
            })
            .collect()
    }

    /// Map each hardlink identity to the package path carrying its contents.
    fn hardlink_target_paths(&self) -> HashMap<HardlinkIdentity, PathBuf> {
        self.hardlink_content_indices
            .iter()
            .map(|(identity, &index)| (*identity, self.file_entries[index].path()))
            .collect()
    }
}

/// Group regular, non-ghost entries that share an RPM device and inode.
fn hardlink_groups(
    file_entries: &[FileEntry<'_>],
    identities: &[Option<HardlinkIdentity>],
) -> HashMap<HardlinkIdentity, Vec<usize>> {
    let mut groups = HashMap::new();
    for (index, entry) in file_entries.iter().enumerate() {
        if entry.file_type() == FileType::Regular
            && !entry.flags().contains(FileFlags::GHOST)
            && let Some(identity) = identities.get(index).copied().flatten()
        {
            groups.entry(identity).or_insert_with(Vec::new).push(index);
        }
    }
    groups.retain(|_, indexes| indexes.len() > 1);
    groups
}

#[cfg(windows)]
fn symlink(original: impl AsRef<Path>, link: impl AsRef<Path>) -> Result<(), Error> {
    let original = original.as_ref();

    let Ok(metadata) = original.metadata() else {
        // Windows symlink creation requires the target to exist and be accessible.
        // Relative symlinks (e.g., "../dir") or targets outside the extraction directory
        // will fail, so we silently skip them to allow extraction to continue.
        // This matches RPM's behavior where symlinks are informational metadata.
        return Ok(());
    };

    if metadata.is_dir() {
        std::os::windows::fs::symlink_dir(original, link)?;
    } else {
        std::os::windows::fs::symlink_file(original, link)?;
    }

    Ok(())
}

#[cfg(unix)]
fn symlink(original: impl AsRef<Path>, link: impl AsRef<Path>) -> Result<(), Error> {
    std::os::unix::fs::symlink(original, link)?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn symlink(_original: impl AsRef<Path>, _link: impl AsRef<Path>) -> Result<(), Error> {
    Err(Error::UnsupportedSymlink)
}

/// Convert an RPM path into a path relative to the extraction root.
fn extraction_relative_path(path: &Path) -> Result<PathBuf, Error> {
    let relative = path.strip_prefix(Path::new("/")).unwrap_or(path);
    let mut sanitized = PathBuf::new();

    for component in relative.components() {
        match component {
            Component::Normal(component) => sanitized.push(component),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(Error::InvalidDestinationPath {
                    path: path.display().to_string(),
                    desc: "path contains a parent-directory component",
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(Error::InvalidDestinationPath {
                    path: path.display().to_string(),
                    desc: "path is not relative to the extraction root",
                });
            }
        }
    }

    Ok(sanitized)
}

/// Ensure `relative` exists below `root` as real directories without following symbolic links.
///
/// `relative` must contain only normal path components, as produced by
/// [`extraction_relative_path`]. Existing components are inspected with
/// [`fs::symlink_metadata`] so symbolic links are rejected instead of traversed.
/// Missing components are created one at a time.
///
/// This protects extraction from package-controlled traversal and pre-existing destination
/// symlinks. It does not prevent a concurrent process from replacing a checked component; use a
/// newly created extraction directory that untrusted processes cannot modify.
fn ensure_safe_directory(root: &Path, relative: &Path) -> Result<PathBuf, Error> {
    let mut directory = root.to_path_buf();

    for component in relative.components() {
        let Component::Normal(component) = component else {
            unreachable!("extraction paths are sanitized before directory creation");
        };
        directory.push(component);

        // `metadata` follows links, but containment requires inspecting the component itself.
        match fs::symlink_metadata(&directory) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(Error::InvalidDestinationPath {
                    path: directory.display().to_string(),
                    desc: "path contains a symbolic link",
                });
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(Error::InvalidDestinationPath {
                    path: directory.display().to_string(),
                    desc: "path contains a non-directory component",
                });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(&directory) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        // Another process created the component after our lookup; verify it
                        // satisfies the same invariant before continuing.
                        let metadata = fs::symlink_metadata(&directory)?;
                        if metadata.file_type().is_symlink() {
                            return Err(Error::InvalidDestinationPath {
                                path: directory.display().to_string(),
                                desc: "path contains a symbolic link",
                            });
                        }
                        if !metadata.is_dir() {
                            return Err(Error::InvalidDestinationPath {
                                path: directory.display().to_string(),
                                desc: "path contains a non-directory component",
                            });
                        }
                    }
                    Err(error) => return Err(Error::Io(error)),
                }
            }
            Err(error) => return Err(Error::Io(error)),
        }
    }

    Ok(directory)
}

/// Resolve an RPM entry path and ensure its parent directory remains below `root`.
fn extraction_path(root: &Path, path: &Path) -> Result<PathBuf, Error> {
    let relative = extraction_relative_path(path)?;
    if relative.as_os_str().is_empty() {
        return Err(Error::InvalidDestinationPath {
            path: path.display().to_string(),
            desc: "path resolves to the extraction root",
        });
    }

    let parent = relative
        .parent()
        .expect("non-empty relative path has a parent");
    ensure_safe_directory(root, parent)?;
    Ok(root.join(relative))
}

/// Reject a symbolic-link destination before an operation would follow it.
fn reject_symlink_destination(path: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(Error::InvalidDestinationPath {
            path: path.display().to_string(),
            desc: "destination is a symbolic link",
        }),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::Io(error)),
    }
}

#[cfg(test)]
mod extraction_path_tests {
    use super::*;

    #[test]
    /// Reject package paths that would escape the extraction directory.
    fn rejects_parent_directory_components() {
        let err = extraction_relative_path(Path::new("/usr/../etc/passwd")).unwrap_err();

        assert!(matches!(err, Error::InvalidDestinationPath { .. }));
    }

    #[cfg(unix)]
    #[test]
    /// Refuse to create a child below a symlink that points outside the extraction root.
    fn rejects_symlinked_directory_component() -> Result<(), Box<dyn std::error::Error>> {
        let temp_dir = tempfile::tempdir()?;
        let root = temp_dir.path().join("root");
        let outside = temp_dir.path().join("outside");
        fs::create_dir(&root)?;
        fs::create_dir(&outside)?;
        std::os::unix::fs::symlink(&outside, root.join("link"))?;

        let err = ensure_safe_directory(&root, Path::new("link/child")).unwrap_err();

        assert!(matches!(err, Error::InvalidDestinationPath { .. }));
        assert!(!outside.join("child").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    /// Refuse to overwrite a symlink destination that could redirect a file write.
    fn rejects_symlink_destination() -> Result<(), Box<dyn std::error::Error>> {
        let temp_dir = tempfile::tempdir()?;
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        fs::write(&target, b"original")?;
        std::os::unix::fs::symlink(&target, &link)?;

        let err = reject_symlink_destination(&link).unwrap_err();

        assert!(matches!(err, Error::InvalidDestinationPath { .. }));
        assert_eq!(fs::read(target)?, b"original");
        Ok(())
    }
}

impl Package {
    /// Iterate over the file contents of the package payload.
    ///
    /// Entries are returned in payload order, which may differ from the order of
    /// [`PackageMetadata::get_file_entries()`]. Ghost entries absent from the
    /// payload are returned afterward. If a legacy payload contains a ghost
    /// record, it is returned in payload order without content.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let package = rpm::Package::open("tests/assets/RPMS/v4/rpm-basic-2.3.4-5.el9.noarch.rpm")?;
    /// for entry in package.files()? {
    ///     let file = entry?;
    ///     if let Some(content) = file.content() {
    ///         println!("{} is {} bytes", file.metadata.path().display(), content.len());
    ///     }
    /// }
    /// # Ok(()) }
    /// ```
    pub fn files(&self) -> Result<FileIterator<'_>, Error> {
        let layout = PayloadLayout::new(&self.metadata, self.metadata.get_file_entries()?);
        let archive = decompress_stream(io::Cursor::new(&self.payload))?;

        Ok(FileIterator::new(archive, layout))
    }

    /// Extract all contents of the package payload to a given directory.
    ///
    /// # Implementation
    ///
    /// If the destination is nested, its parent directories must already exist. If the destination
    /// itself already exists, the operation will fail. All extracted files are written relative
    /// to it; extraction does not install files into their RPM paths.
    ///
    /// # Extraction safety
    ///
    /// Package paths containing parent-directory components are rejected. Extraction also refuses
    /// existing symbolic links and non-directory components below the destination, rather than
    /// following them. This protects against package-controlled path traversal and pre-existing
    /// links in the destination tree.
    ///
    /// ## Platform-specific behavior
    ///
    /// **Windows**: Symbolic links are only created if their target exists at extraction time.
    /// Symlinks with relative targets (e.g., `../dir`) or targets outside the extraction
    /// directory will be silently skipped. This is because Windows symlink creation requires
    /// the target to exist and be accessible.
    ///
    /// **Unix**: All symbolic links are created regardless of whether their target exists.
    ///
    /// Device nodes, FIFOs, and sockets are not created during extraction. Their metadata remains
    /// available through [`PackageMetadata::get_file_entries()`].
    ///
    /// # Examples
    ///
    /// ```text
    /// let package = rpm::Package::open("tests/assets/RPMS/v4/rpm-basic-2.3.4-5.el9.noarch.rpm")?;
    /// package.extract(&package.metadata.get_name()?)?;
    /// ```
    pub fn extract(&self, dest: impl AsRef<Path>) -> Result<(), Error> {
        fs::create_dir(&dest)?;

        let dirs = self
            .metadata
            .header
            .get_entry_data_as_string_array(IndexTag::RPMTAG_DIRNAMES)?;

        // pull every base directory name in the package and create the directory in advance
        for dir in &dirs {
            let relative = extraction_relative_path(Path::new(dir))?;
            ensure_safe_directory(dest.as_ref(), &relative)?;
        }

        let layout = PayloadLayout::new(&self.metadata, self.metadata.get_file_entries()?);
        let identity_by_path = layout.identities_by_path();
        let hardlink_target_paths = layout.hardlink_target_paths();
        let mut deferred_hardlinks = Vec::new();

        let archive = decompress_stream(io::Cursor::new(&self.payload))?;
        let mut files = FileIterator::new(archive, layout);

        // Iterate in payload order. This is important for hardlink sets because
        // RPM header order and CPIO payload order need not be identical.
        for file in &mut files {
            let file = file?;
            let file_entry = &file.metadata;
            // Ghost files are not present in the payload archive and should not be created.
            if file_entry.flags.contains(FileFlags::GHOST) {
                continue;
            }
            let entry_path = file_entry.path();
            let file_path = extraction_path(dest.as_ref(), &entry_path)?;
            match file_entry.file_type() {
                FileType::Dir => {
                    let relative = extraction_relative_path(&entry_path)?;
                    ensure_safe_directory(dest.as_ref(), &relative)?;
                    #[cfg(unix)]
                    {
                        let perms = fs::Permissions::from_mode(file_entry.permissions().into());
                        fs::set_permissions(&file_path, perms)?;
                    }
                }
                FileType::Regular => {
                    let identity = identity_by_path.get(&entry_path).copied();
                    let hardlink_target = identity.and_then(|identity| {
                        hardlink_target_paths.get(&identity).map(|target| {
                            dest.as_ref()
                                .join(target.strip_prefix("/").unwrap_or(dest.as_ref()))
                        })
                    });
                    let missing_content = match hardlink_target {
                        Some(target) if target != file_path => {
                            deferred_hardlinks.push((target, file_path));
                            continue;
                        }
                        Some(_) => "hardlink target has no payload content",
                        None => "regular file has no payload content",
                    };
                    let content = file.content.as_deref().ok_or_else(|| {
                        Error::Io(io::Error::new(io::ErrorKind::InvalidData, missing_content))
                    })?;
                    reject_symlink_destination(&file_path)?;
                    let mut f = fs::File::create(&file_path)?;
                    f.write_all(content)?;
                    #[cfg(unix)]
                    {
                        let perms = fs::Permissions::from_mode(file_entry.permissions().into());
                        f.set_permissions(perms)?;
                    }
                }
                FileType::SymbolicLink => {
                    // broken symlinks (common for debuginfo handling) are perceived as not existing by "exists()"
                    if file_path.exists() || file_path.symlink_metadata().is_ok() {
                        fs::remove_file(&file_path)?;
                    }
                    symlink(file_entry.linkto().unwrap_or(""), &file_path)?;
                }
                // Skip special file types (e.g. device nodes, FIFOs, sockets) during extraction.
                _ => {}
            }
        }

        for (target, link) in deferred_hardlinks {
            fs::hard_link(target, link)?;
        }

        Ok(())
    }
}

pub struct FileIterator<'a> {
    file_entries: Vec<FileEntry<'a>>,
    archive: Box<dyn io::Read + 'a>,
    payload_sizes: Vec<u64>,
    payload_presence: Vec<bool>,
    /// Number of entries yielded, including ghosts emitted after the payload.
    count: usize,
    /// Set after the CPIO trailer has been consumed; subsequent entries are ghosts.
    payload_done: bool,
    /// Header indexes for entries that have no payload record.
    ghosts: Vec<usize>,
    /// Position of the next ghost to consider.
    ghost_index: usize,
    /// Tracks header entries already matched to a payload record or emitted as ghosts.
    seen: Vec<bool>,
}

#[derive(Debug)]
pub struct RpmFile<'a> {
    pub metadata: FileEntry<'a>,
    /// Content from the payload, or `None` when the entry has no payload data.
    content: Option<Vec<u8>>,
}

impl<'a> FileIterator<'a> {
    /// Create a file iterator from a prepared payload layout and archive.
    fn new(archive: Box<dyn io::Read + 'a>, layout: PayloadLayout<'a>) -> Self {
        let file_count = layout.file_entries.len();

        Self {
            file_entries: layout.file_entries,
            archive,
            payload_sizes: layout.payload_sizes,
            payload_presence: layout.payload_presence,
            count: 0,
            payload_done: false,
            ghosts: layout.ghosts,
            ghost_index: 0,
            seen: vec![false; file_count],
        }
    }
}

impl<'a> RpmFile<'a> {
    /// Returns whether this entry's content is represented in the payload.
    pub fn has_payload(&self) -> bool {
        self.content.is_some()
    }

    /// Returns the payload content, or `None` when this entry has no payload data.
    pub fn content(&self) -> Option<&[u8]> {
        self.content.as_deref()
    }

    /// Consumes the file and returns its payload content, if present.
    pub fn into_content(self) -> Option<Vec<u8>> {
        self.content
    }

    /// Constructs a file from metadata and optional payload content.
    #[cfg(feature = "python")]
    pub(crate) fn from_parts(metadata: FileEntry<'a>, content: Option<Vec<u8>>) -> Self {
        Self { metadata, content }
    }

    /// Convert this file and its metadata to an owned value.
    pub fn into_owned(self) -> RpmFile<'static> {
        RpmFile {
            metadata: self.metadata.into_owned(),
            content: self.content,
        }
    }
}

impl<'a> Iterator for FileIterator<'a> {
    type Item = Result<RpmFile<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.count >= self.file_entries.len() {
            return None;
        }

        loop {
            if !self.payload_done {
                let reader = payload::Reader::new(
                    &mut self.archive,
                    &self.file_entries,
                    Some(&self.payload_sizes),
                );

                let mut entry_reader = match reader {
                    Ok(reader) => reader,
                    Err(e) => return Some(Err(Error::Io(e))),
                };
                if entry_reader.is_trailer() {
                    // Ghosts are not represented in the payload, so emit them only after
                    // all payload entries have been returned.
                    self.payload_done = true;
                    continue;
                }

                // CPIO payload order is independent of RPM header order. Resolve the
                // payload record to its header entry before returning it.
                let payload_index = match entry_reader.stripped_file_index().or_else(|| {
                    entry_reader.cpio_name().and_then(|name| {
                        self.file_entries
                            .iter()
                            .position(|entry| cpio_path_matches(name, entry))
                    })
                }) {
                    Some(index) => index,
                    None => {
                        return Some(Err(Error::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "payload entry does not match an RPM file header",
                        ))));
                    }
                };
                if self.seen[payload_index] {
                    return Some(Err(Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "payload contains a duplicate RPM file entry",
                    ))));
                }
                // Older RPMs could incorrectly include ghosts in the payload. Drain the
                // record without exposing its contents, then emit the ghost only once.
                if self.file_entries[payload_index]
                    .flags
                    .contains(FileFlags::GHOST)
                {
                    if let Err(e) = entry_reader.finish() {
                        return Some(Err(Error::Io(e)));
                    }
                    self.seen[payload_index] = true;
                    self.count += 1;
                    return Some(Ok(RpmFile {
                        metadata: self.file_entries[payload_index].clone(),
                        content: None,
                    }));
                }

                if let Err(error) = validate_cpio_payload_size(
                    &entry_reader,
                    payload_index,
                    self.payload_sizes[payload_index],
                ) {
                    return Some(Err(error));
                }

                let mut content = Vec::new();
                if let Err(e) = entry_reader.read_to_end(&mut content) {
                    return Some(Err(Error::Io(e)));
                }
                if let Err(e) = entry_reader.finish() {
                    return Some(Err(Error::Io(e)));
                }
                let content = if self.payload_presence[payload_index] {
                    Some(content)
                } else {
                    None
                };

                self.seen[payload_index] = true;
                self.count += 1;
                return Some(Ok(RpmFile {
                    metadata: self.file_entries[payload_index].clone(),
                    content,
                }));
            }

            if let Some(file_index) = next_ghost(
                &self.ghosts,
                &mut self.ghost_index,
                &mut self.seen,
                &mut self.count,
            ) {
                return Some(Ok(RpmFile {
                    metadata: self.file_entries[file_index].clone(),
                    content: None,
                }));
            }
            return None;
        }
    }
}

/// Return the next unseen ghost and mark it as yielded.
///
/// Ghosts may already have been matched to a payload entry in malformed or
/// legacy packages, so those entries are skipped here. The returned entry is
/// marked in `seen` and included in `count` before it is returned.
///
/// Shared between the streaming `PackageReader` and `FileIterator` implementations.
fn next_ghost(
    ghosts: &[usize],
    ghost_index: &mut usize,
    seen: &mut [bool],
    count: &mut usize,
) -> Option<usize> {
    while *ghost_index < ghosts.len() {
        let file_index = ghosts[*ghost_index];
        *ghost_index += 1;
        if !seen[file_index] {
            seen[file_index] = true;
            *count += 1;
            return Some(file_index);
        }
    }
    None
}

fn cpio_path_matches(name: &str, entry: &FileEntry<'_>) -> bool {
    let cpio_path = name.strip_prefix("./").unwrap_or(name);
    let entry_path = entry.path();
    let entry_path = entry_path.to_string_lossy();
    cpio_path == entry_path.strip_prefix('/').unwrap_or(&entry_path)
}

/// Validate a standard CPIO entry against the RPM payload layout.
///
/// Stripped CPIO has no encoded size, and legacy ghost entries remain exempt
/// for compatibility.
fn validate_cpio_payload_size<R: io::Read>(
    reader: &payload::Reader<R>,
    file_index: usize,
    expected_size: u64,
) -> Result<(), Error> {
    if let Some(actual_size) = reader.cpio_file_size()
        && actual_size != expected_size
    {
        return Err(Error::FileSizeMismatch {
            index: file_index,
            left: FileSizeSource::RpmMetadata,
            left_size: expected_size,
            right: FileSizeSource::CpioArchive,
            right_size: actual_size,
        });
    }

    Ok(())
}

impl ExactSizeIterator for FileIterator<'_> {
    fn len(&self) -> usize {
        self.file_entries.len() - self.count
    }
}

/// A streaming reader for an RPM package payload.
///
/// Unlike [`Package`], this avoids loading the entire payload into memory.
/// Call [`next_file`](Self::next_file) repeatedly to walk the archive one entry at a time.
///
/// Ghost files are returned with an empty body, matching the behaviour of
/// [`Package::files`]. Entries are returned in payload order; header-only ghosts
/// follow afterward. Legacy ghost records are returned at their archive position.
///
/// # Note on iteration
///
/// `PackageReader` does not implement [`Iterator`] because each
/// [`StreamingRpmFile`] mutably borrows the reader until it is dropped or
/// [`StreamingRpmFile::finish`] is called. Use a `while let` loop:
///
/// ```
/// # #[cfg(feature = "payload")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::io::Read;
///
/// let mut reader = rpm::PackageReader::open(
///     "tests/assets/RPMS/v6/rpm-basic-2.3.4-5.el9.noarch.rpm",
/// )?;
/// println!("Package: {}", reader.metadata.get_nevra()?);
///
/// while let Some(mut file) = reader.next_file()? {
///     let mut buf = Vec::new();
///     file.read_to_end(&mut buf)?;
///     println!("  {} ({} bytes)", file.metadata.path().display(), buf.len());
///     // Explicitly drain any remaining bytes and propagate errors.
///     // This is optional — unread bytes are drained automatically on drop,
///     // but drop silences errors.
///     file.finish()?;
/// }
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "payload"))]
/// # fn main() {}
/// ```
#[cfg(feature = "payload")]
pub struct PackageReader {
    /// Package headers and metadata.
    pub metadata: PackageMetadata,
    file_entries: Vec<FileEntry<'static>>,
    archive: Box<dyn Read>,
    payload_sizes: Vec<u64>,
    payload_presence: Vec<bool>,
    /// Number of entries yielded, including ghosts emitted after the payload.
    count: usize,
    /// Set after the CPIO trailer has been consumed; subsequent entries are ghosts.
    payload_done: bool,
    /// Header indexes for entries that have no payload record.
    ghosts: Vec<usize>,
    /// Position of the next ghost to consider.
    ghost_index: usize,
    /// Tracks header entries already matched to a payload record or emitted as ghosts.
    seen: Vec<bool>,
}

#[cfg(feature = "payload")]
impl PackageReader {
    /// Open an RPM package file for streaming payload access.
    ///
    /// Only the package headers are read upfront; payload bytes are decompressed
    /// on demand as you call [`next_file`](Self::next_file).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let file = fs::File::open(path.as_ref())?;
        let buf_reader = io::BufReader::new(file);
        Self::parse(buf_reader)
    }

    /// Parse an RPM package from an existing reader for streaming payload access.
    ///
    /// Only the package headers are read upfront; payload bytes are decompressed
    /// on demand as you call [`next_file`](Self::next_file).
    pub fn parse(mut input: impl io::BufRead + 'static) -> Result<Self, Error> {
        let metadata = PackageMetadata::parse(&mut input)?;
        let file_entries: Vec<_> = metadata
            .get_file_entries()?
            .into_iter()
            .map(|e| e.into_owned())
            .collect();
        let layout = PayloadLayout::new(&metadata, file_entries);
        let PayloadLayout {
            file_entries,
            ghosts,
            payload_sizes,
            payload_presence,
            ..
        } = layout;
        let file_count = file_entries.len();
        let archive = decompress_stream(input)?;
        Ok(PackageReader {
            metadata,
            file_entries,
            archive,
            payload_sizes,
            payload_presence,
            count: 0,
            payload_done: false,
            ghosts,
            ghost_index: 0,
            seen: vec![false; file_count],
        })
    }

    /// Return the next file from the payload, or `None` at end of archive.
    ///
    /// Ghost files are returned with an empty body. Any legacy ghost record in
    /// the payload is drained without exposing its contents.
    ///
    /// The returned [`StreamingRpmFile`] holds a mutable borrow on the underlying
    /// decompression stream. Drop it or call [`StreamingRpmFile::finish`] before
    /// calling `next_file` again.
    pub fn next_file(&mut self) -> Result<Option<StreamingRpmFile<'_>>, Error> {
        if !self.payload_done {
            let reader = payload::Reader::new(
                &mut self.archive,
                &self.file_entries,
                Some(&self.payload_sizes),
            )
            .map_err(Error::Io)?;
            if !reader.is_trailer() {
                let file_index = reader
                    .stripped_file_index()
                    .or_else(|| {
                        reader.cpio_name().and_then(|name| {
                            self.file_entries
                                .iter()
                                .position(|entry| cpio_path_matches(name, entry))
                        })
                    })
                    .ok_or_else(|| {
                        Error::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "payload entry does not match an RPM file header",
                        ))
                    })?;
                if self.seen[file_index] {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "payload contains a duplicate RPM file entry",
                    )));
                }
                if self.file_entries[file_index]
                    .flags
                    .contains(FileFlags::GHOST)
                {
                    reader.finish().map_err(Error::Io)?;
                    self.seen[file_index] = true;
                    self.count += 1;
                    return Ok(Some(StreamingRpmFile {
                        metadata: self.file_entries[file_index].clone(),
                        reader: None,
                        payload_present: false,
                    }));
                }
                validate_cpio_payload_size(&reader, file_index, self.payload_sizes[file_index])?;
                let payload_present = self.payload_presence[file_index];
                self.seen[file_index] = true;
                self.count += 1;

                return Ok(Some(StreamingRpmFile {
                    metadata: self.file_entries[file_index].clone(),
                    reader: Some(reader),
                    payload_present,
                }));
            }
            self.payload_done = true;
        }

        if let Some(file_index) = next_ghost(
            &self.ghosts,
            &mut self.ghost_index,
            &mut self.seen,
            &mut self.count,
        ) {
            return Ok(Some(StreamingRpmFile {
                metadata: self.file_entries[file_index].clone(),
                reader: None,
                payload_present: false,
            }));
        }
        Ok(None)
    }
}

/// A single file from an RPM package payload, readable without buffering the full archive.
///
/// Implements [`Read`](io::Read) to stream the file's bytes. Any unread bytes are
/// drained on [`drop`] (best-effort; errors are silenced). Call [`finish`](Self::finish)
/// explicitly if you need to propagate drain errors.
#[cfg(feature = "payload")]
pub struct StreamingRpmFile<'a> {
    /// Metadata for this file (path, permissions, timestamps, digest, …).
    pub metadata: FileEntry<'static>,
    payload_present: bool,
    // None for ghost files and after finish() is called.
    reader: Option<payload::Reader<&'a mut Box<dyn Read>>>,
}

#[cfg(feature = "payload")]
impl StreamingRpmFile<'_> {
    /// Returns whether this entry's content is represented in the payload.
    pub fn has_payload(&self) -> bool {
        self.payload_present
    }

    /// Drain any unread bytes and return any IO error encountered.
    ///
    /// This is optional — [`Drop`] drains automatically — but calling `finish`
    /// explicitly lets you propagate errors that would otherwise be silenced.
    /// After this call, further reads return `Ok(0)`.
    ///
    /// If this returns an error, the underlying decompression stream is in an
    /// indeterminate position — subsequent [`PackageReader::next_file`] calls
    /// will likely return corrupt data.
    pub fn finish(&mut self) -> io::Result<()> {
        if let Some(reader) = self.reader.take() {
            reader.finish()?;
        }
        Ok(())
    }
}

#[cfg(feature = "payload")]
impl io::Read for StreamingRpmFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.reader.as_mut() {
            Some(r) => r.read(buf),
            None => Ok(0),
        }
    }
}

#[cfg(feature = "payload")]
impl Drop for StreamingRpmFile<'_> {
    fn drop(&mut self) {
        // Best-effort drain; errors are silenced. Use finish() to propagate them.
        if let Some(reader) = self.reader.take() {
            let _ = reader.finish();
        }
    }
}

#[cfg(test)]
mod test_payload_layout {
    use super::*;
    use crate::Timestamp;
    use std::borrow::Cow;

    /// Create a regular header entry with a controllable size and flags.
    fn regular_entry(name: &'static str, size: u64, flags: FileFlags) -> FileEntry<'static> {
        FileEntry {
            dirname: Cow::Borrowed("/"),
            basename: Cow::Borrowed(name),
            mode: FileMode::regular(0o644),
            user: Cow::Borrowed("root"),
            group: Cow::Borrowed("root"),
            language: None,
            modified_at: Timestamp(0),
            size,
            rdev: 0,
            flags,
            digest: None,
            caps: None,
            linkto: None,
            ima_signature: None,
        }
    }

    /// Only members sharing both device and inode form a hardlink set; earlier members carry no data.
    #[test]
    fn groups_by_device_and_inode_and_sizes_stripped_members() {
        let entries = vec![
            regular_entry("alpha-1", 23, FileFlags::empty()),
            regular_entry("beta", 11, FileFlags::empty()),
            regular_entry("alpha-2", 23, FileFlags::empty()),
        ];
        let identity = |device, inode| Some(HardlinkIdentity { device, inode });
        let alpha = HardlinkIdentity {
            device: 1,
            inode: 7,
        };
        let layout = PayloadLayout::from_identities(
            entries,
            vec![identity(1, 7), identity(2, 7), identity(1, 7)],
        );

        assert_eq!(layout.payload_sizes, vec![0, 11, 23]);
        assert_eq!(layout.hardlink_content_indices.get(&alpha), Some(&2));
        assert_eq!(
            layout.hardlink_target_paths().get(&alpha),
            Some(&PathBuf::from("/alpha-2"))
        );
    }

    /// Existing and missing ghosts have no payload, even if the existing ghost has a header size.
    #[test]
    fn ghosts_and_incomplete_identities_are_not_hardlink_members() {
        let entries = vec![
            regular_entry("existing-ghost", 17, FileFlags::GHOST),
            regular_entry("missing-ghost", 0, FileFlags::GHOST),
            regular_entry("real-1", 19, FileFlags::empty()),
            regular_entry("real-2", 19, FileFlags::empty()),
            regular_entry("unmatched", 13, FileFlags::empty()),
        ];
        let identity = HardlinkIdentity {
            device: 3,
            inode: 9,
        };
        let layout = PayloadLayout::from_identities(
            entries,
            vec![
                Some(identity),
                Some(identity),
                Some(identity),
                Some(identity),
                None,
            ],
        );

        assert_eq!(layout.ghosts, vec![0, 1]);
        assert_eq!(layout.file_entries[0].size(), 17);
        assert_eq!(layout.file_entries[1].size(), 0);
        assert_eq!(layout.payload_sizes, vec![0, 0, 0, 19, 13]);
        assert_eq!(
            layout.payload_presence,
            vec![false, false, false, true, true]
        );
        assert_eq!(layout.hardlink_content_indices.get(&identity), Some(&3));
    }
}

/// These tests cover payload + metadata integration, but they do equality tests on
/// non-public fields / types, so they can't be actual integration tests, even though
/// they otherwise would make more sense as integration tests.
#[cfg(test)]
mod test_payload_integration {
    use super::payload::{Builder as CpioBuilder, Reader as CpioReader, trailer};
    use crate::*;
    use pretty_assertions::assert_eq;
    use sha2::{Digest, Sha256};
    use std::borrow::Cow;
    use std::io::{Read, Write};
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    #[test]
    /// Reject a standard CPIO entry whose encoded size conflicts with RPM metadata.
    fn rejects_cpio_size_that_does_not_match_metadata() -> Result<(), Box<dyn std::error::Error>> {
        let mut writer = CpioBuilder::new("./mismatch").write_cpio(Vec::new(), 3);
        writer.write_all(b"abc")?;
        let bytes = writer.finish()?;
        let reader = CpioReader::new(bytes.as_slice(), &[], None)?;

        let err = super::validate_cpio_payload_size(&reader, 0, 4).unwrap_err();
        assert!(matches!(
            err,
            Error::FileSizeMismatch {
                index: 0,
                left: FileSizeSource::RpmMetadata,
                left_size: 4,
                right: FileSizeSource::CpioArchive,
                right_size: 3,
            }
        ));

        Ok(())
    }

    pub mod pkgs {
        pub mod v4 {
            pub const RPM_EMPTY: &str = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/assets/RPMS/v4/rpm-empty-0-0.x86_64.rpm"
            );
            pub const RPM_BASIC: &str = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/assets/RPMS/v4/rpm-basic-2.3.4-5.el9.noarch.rpm"
            );

            pub mod src {
                pub const RPM_EMPTY_SRC: &str = concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/assets/SRPMS/v4/rpm-empty-0-0.src.rpm"
                );
            }
        }

        pub mod v6 {
            pub const RPM_EMPTY: &str = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/assets/RPMS/v6/rpm-empty-0-0.x86_64.rpm"
            );
            pub const RPM_BASIC: &str = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/assets/RPMS/v6/rpm-basic-2.3.4-5.el9.noarch.rpm"
            );
            pub const RPM_FILE_ATTRS: &str = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/assets/RPMS/v6/rpm-file-attrs-1.0-1.noarch.rpm"
            );
            pub const RPM_FILE_TYPES: &str = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/assets/RPMS/v6/rpm-file-types-1.0-1.noarch.rpm"
            );
            pub const RPM_SPECIAL_FILES: &str = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/assets/RPMS/v6/rpm-special-files-1.0-1.noarch.rpm"
            );
            pub const RPM_HARDLINKS: &str = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/assets/RPMS/v6/rpm-hardlinks-1.0-1.noarch.rpm"
            );

            pub mod compressed {
                pub const RPM_BASIC_GZIP: &str = concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/assets/RPMS/v6/gzip/rpm-basic-2.3.4-5.el9.noarch.rpm"
                );
                pub const RPM_BASIC_ZSTD: &str = concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/assets/RPMS/v6/zstd/rpm-basic-2.3.4-5.el9.noarch.rpm"
                );
                pub const RPM_BASIC_XZ: &str = concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/assets/RPMS/v6/xz/rpm-basic-2.3.4-5.el9.noarch.rpm"
                );
            }

            pub mod src {
                pub const RPM_EMPTY_SRC: &str = concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/assets/SRPMS/v6/rpm-empty-0-0.src.rpm"
                );
            }
        }
    }

    /// SOURCE_DATE_EPOCH used for building fixture packages (from build_packages.sh)
    /// This timestamp is April 9, 2023 19:29:19 UTC
    pub const FIXTURE_SOURCE_DATE: u32 = 1681068559;

    /// Helper to calculate SHA256 digest of content and return as hex string
    fn calculate_sha256(content: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content);
        const_hex::encode(hasher.finalize())
    }

    /// Test that Package::files() correctly extracts file contents from an
    /// uncompressed RPM package.
    #[test]
    fn test_files_v6_uncompressed() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::RPM_BASIC)?;
        test_basic_package_files(&package)
    }

    /// Test that Package::files() correctly extracts file contents from a
    /// gzip-compressed RPM package.
    #[test]
    #[cfg(feature = "gzip-compression")]
    fn test_files_v6_gzip() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::compressed::RPM_BASIC_GZIP)?;
        test_basic_package_files(&package)
    }

    /// Test that Package::files() correctly extracts file contents from a
    /// zstd-compressed RPM package.
    #[test]
    #[cfg(feature = "zstd-compression")]
    fn test_files_v6_zstd() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::compressed::RPM_BASIC_ZSTD)?;
        test_basic_package_files(&package)
    }

    /// Test that Package::files() correctly extracts file contents from an
    /// xz-compressed RPM package.
    #[test]
    #[cfg(feature = "xz-compression")]
    fn test_files_v6_xz() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::compressed::RPM_BASIC_XZ)?;
        test_basic_package_files(&package)
    }

    /// Test that Package::files() correctly extracts file contents from a v4 RPM package,
    /// verifying that v4 and v6 formats produce identical results.
    #[test]
    fn test_files_v4_uncompressed() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v4::RPM_BASIC)?;
        test_basic_package_files(&package)
    }

    /// Test extraction and payload iteration for RPM hardlink sets.
    #[test]
    fn test_hardlinks() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::RPM_HARDLINKS)?;
        let files: Vec<_> = package.files()?.collect::<Result<_, _>>()?;
        let find_file = |path: &str| {
            files
                .iter()
                .find(|file| file.metadata.path() == Path::new(path))
                .expect("file should be present")
        };
        let find_content = |path: &str| {
            files
                .iter()
                .find(|file| file.metadata.path() == Path::new(path))
                .expect("file should be present")
                .content
                .as_deref()
                .unwrap_or_default()
        };

        assert_eq!(find_content("/opt/rpm-hardlinks/alpha-1"), b"");
        assert_eq!(find_content("/opt/rpm-hardlinks/alpha-2"), b"");
        assert_eq!(
            find_content("/opt/rpm-hardlinks/alpha-3"),
            b"shared-content-alpha\n"
        );
        assert_eq!(find_content("/opt/rpm-hardlinks/beta-1"), b"");
        assert_eq!(
            find_content("/opt/rpm-hardlinks/beta-2"),
            b"shared-content-beta\n"
        );
        assert!(!find_file("/opt/rpm-hardlinks/alpha-1").has_payload());
        assert!(!find_file("/opt/rpm-hardlinks/alpha-2").has_payload());
        assert!(find_file("/opt/rpm-hardlinks/alpha-3").has_payload());
        assert!(!find_file("/opt/rpm-hardlinks/beta-1").has_payload());
        assert!(find_file("/opt/rpm-hardlinks/beta-2").has_payload());

        // check that when extracted, the contents of the hardlinks are as expected
        // for all instances including ones which have empty contents in the archive
        let temp_dir = tempfile::tempdir()?;
        let extract_path = temp_dir.path().join("rpm-hardlinks");
        package.extract(&extract_path)?;
        verify_extracted_files(&extract_path, &files)?;
        assert_eq!(
            std::fs::read(extract_path.join("opt/rpm-hardlinks/alpha-1"))?,
            b"shared-content-alpha\n"
        );
        assert_eq!(
            std::fs::read(extract_path.join("opt/rpm-hardlinks/alpha-2"))?,
            b"shared-content-alpha\n"
        );
        assert_eq!(
            std::fs::read(extract_path.join("opt/rpm-hardlinks/alpha-3"))?,
            b"shared-content-alpha\n"
        );
        assert_eq!(
            std::fs::read(extract_path.join("opt/rpm-hardlinks/beta-1"))?,
            b"shared-content-beta\n"
        );

        // check the inodes on disk directly
        #[cfg(unix)]
        {
            let inode = |path: &str| -> Result<u64, Box<dyn std::error::Error>> {
                Ok(std::fs::metadata(extract_path.join(path))?.ino())
            };
            let alpha = inode("opt/rpm-hardlinks/alpha-1")?;
            assert_eq!(alpha, inode("opt/rpm-hardlinks/alpha-2")?);
            assert_eq!(alpha, inode("opt/rpm-hardlinks/alpha-3")?);

            let beta = inode("opt/rpm-hardlinks/beta-1")?;
            assert_eq!(beta, inode("opt/rpm-hardlinks/beta-2")?);
            assert_ne!(alpha, beta);
            assert_ne!(alpha, inode("opt/rpm-hardlinks/standalone")?);
        }

        Ok(())
    }

    /// Decompression leaves gzip-compressed payload entries readable and extractable.
    #[test]
    #[cfg(feature = "gzip-compression")]
    fn test_files_after_decompress_gzip() -> Result<(), Box<dyn std::error::Error>> {
        let mut package = Package::open(pkgs::v6::compressed::RPM_BASIC_GZIP)?;
        assert_eq!(package.payload_compression()?, CompressionType::Gzip);
        package.decompress_payload()?;
        assert_eq!(package.payload_compression()?, CompressionType::None);
        test_basic_package_files(&package)
    }

    /// Decompression leaves zstd-compressed payload entries readable and extractable.
    #[test]
    #[cfg(feature = "zstd-compression")]
    fn test_files_after_decompress_zstd() -> Result<(), Box<dyn std::error::Error>> {
        let mut package = Package::open(pkgs::v6::compressed::RPM_BASIC_ZSTD)?;
        assert_eq!(package.payload_compression()?, CompressionType::Zstd);
        package.decompress_payload()?;
        assert_eq!(package.payload_compression()?, CompressionType::None);
        test_basic_package_files(&package)
    }

    /// Decompression leaves xz-compressed payload entries readable and extractable.
    #[test]
    #[cfg(feature = "xz-compression")]
    fn test_files_after_decompress_xz() -> Result<(), Box<dyn std::error::Error>> {
        let mut package = Package::open(pkgs::v6::compressed::RPM_BASIC_XZ)?;
        assert_eq!(package.payload_compression()?, CompressionType::Xz);
        package.decompress_payload()?;
        assert_eq!(package.payload_compression()?, CompressionType::None);
        test_basic_package_files(&package)
    }

    /// The uncompressed payload path preserves the same files as compressed packages.
    #[test]
    fn test_files_after_decompress_noop() -> Result<(), Box<dyn std::error::Error>> {
        let mut package = Package::open(pkgs::v6::RPM_BASIC)?;
        assert_eq!(package.payload_compression()?, CompressionType::None);
        package.decompress_payload()?;
        assert_eq!(package.payload_compression()?, CompressionType::None);
        test_basic_package_files(&package)
    }

    /// Shared test logic for verifying file extraction across all compression types.
    #[track_caller]
    fn test_basic_package_files(package: &Package) -> Result<(), Box<dyn std::error::Error>> {
        // Verify all three file APIs return consistent data and get files for content verification
        let files = assert_file_apis_consistent(package)?;

        // Extract package and verify extracted files match files() API results
        let temp_dir = tempfile::tempdir()?;
        let extract_path = temp_dir.path().join("rpm-basic");
        package.extract(&extract_path)?;
        verify_extracted_files(&extract_path, &files)?;

        // Load expected file contents from source files
        let expected_config = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/assets/SOURCES/example_config.toml"
        ));
        let expected_script = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/assets/SOURCES/multiplication_tables.py"
        ));
        let expected_hello = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/assets/SOURCES/module/hello.py"
        ));
        let expected_xml = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/assets/SOURCES/example_data.xml"
        ));
        let expected_init = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/assets/SOURCES/module/__init__.py"
        ));

        // File 0: /etc/rpm-basic/example_config.toml
        assert_eq!(files[0].content().unwrap_or_default(), expected_config);
        assert_eq!(
            files[0].metadata,
            FileEntry {
                dirname: Cow::from("/etc/rpm-basic/"),
                basename: Cow::from("example_config.toml"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[0].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::CONFIG,
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[0].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 1: /usr/bin/rpm-basic
        assert_eq!(files[1].content().unwrap_or_default(), expected_script);
        assert_eq!(
            files[1].metadata,
            FileEntry {
                dirname: Cow::from("/usr/bin/"),
                basename: Cow::from("rpm-basic"),
                mode: FileMode::regular(0o0644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[1].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[1].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256
                }),
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 2: /usr/lib/rpm-basic (directory)
        assert_eq!(
            files[2].metadata,
            FileEntry {
                dirname: Cow::from("/usr/lib/"),
                basename: Cow::from("rpm-basic"),
                mode: FileMode::dir(0o0755),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[2].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: None,
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 3: /usr/lib/rpm-basic/module (directory)
        assert_eq!(
            files[3].metadata,
            FileEntry {
                dirname: Cow::from("/usr/lib/rpm-basic/"),
                basename: Cow::from("module"),
                mode: FileMode::dir(0o0755),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[3].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: None,
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 4: /usr/lib/rpm-basic/module/__init__.py
        assert_eq!(files[4].content().unwrap_or_default(), expected_init);
        assert_eq!(
            files[4].metadata,
            FileEntry {
                dirname: Cow::from("/usr/lib/rpm-basic/module/"),
                basename: Cow::from("__init__.py"),
                mode: FileMode::regular(0o0644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[4].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[4].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 5: /usr/lib/rpm-basic/module/hello.py
        assert_eq!(files[5].content().unwrap_or_default(), expected_hello);
        assert_eq!(
            files[5].metadata,
            FileEntry {
                dirname: Cow::from("/usr/lib/rpm-basic/module/"),
                basename: Cow::from("hello.py"),
                mode: FileMode::regular(0o0644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[5].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[5].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 6: /usr/share/doc/rpm-basic (directory)
        assert_eq!(
            files[6].metadata,
            FileEntry {
                dirname: Cow::from("/usr/share/doc/"),
                basename: Cow::from("rpm-basic"),
                mode: FileMode::dir(0o755),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[6].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: None,
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 7: /usr/share/doc/rpm-basic/README
        // README is generated in spec file: echo "No more half measures, Walter." > README
        assert_eq!(
            files[7].content().unwrap_or_default(),
            b"No more half measures, Walter.\n"
        );
        assert_eq!(
            files[7].metadata,
            FileEntry {
                dirname: Cow::from("/usr/share/doc/rpm-basic/"),
                basename: Cow::from("README"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[7].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::DOC,
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[7].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 8: /usr/share/rpm-basic/example_data.xml
        assert_eq!(files[8].content().unwrap_or_default(), expected_xml);
        assert_eq!(
            files[8].metadata,
            FileEntry {
                dirname: Cow::from("/usr/share/rpm-basic/"),
                basename: Cow::from("example_data.xml"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[8].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[8].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256
                }),
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 9: /var/log/rpm-basic/basic.log (ghost file - not in payload)
        assert_eq!(
            files[9].metadata,
            FileEntry {
                dirname: Cow::from("/var/log/rpm-basic/"),
                basename: Cow::from("basic.log"),
                mode: FileMode::regular(0),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[9].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::GHOST,
                digest: None,
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        // File 10: /var/tmp/rpm-basic (directory after ghost file)
        assert_eq!(
            files[10].metadata,
            FileEntry {
                dirname: Cow::from("/var/tmp/"),
                basename: Cow::from("rpm-basic"),
                mode: FileMode::dir(0o0755),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[10].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: None,
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );

        Ok(())
    }

    /// Helper function to verify that extracted files on disk match the files from files() API.
    #[track_caller]
    fn verify_extracted_files(
        extract_path: &std::path::Path,
        files: &[RpmFile],
    ) -> Result<(), Box<dyn std::error::Error>> {
        for file in files {
            let entry_path = file.metadata.path();
            let file_path = extract_path.join(entry_path.strip_prefix("/").unwrap_or(&entry_path));

            if file.metadata.flags().contains(FileFlags::GHOST) {
                // Ghost files should NOT be created during extraction
                assert!(
                    !file.has_payload(),
                    "Ghost file {:?} should not have payload content",
                    entry_path
                );
                assert!(
                    !file_path.exists(),
                    "Ghost file {:?} should NOT exist on disk",
                    entry_path
                );
            } else {
                match file.metadata.file_type() {
                    FileType::Dir => {
                        assert!(
                            file_path.exists() && file_path.is_dir(),
                            "Directory {:?} should exist",
                            entry_path
                        );
                    }
                    FileType::Regular => {
                        assert!(
                            file_path.exists() && file_path.is_file(),
                            "Regular file {:?} should exist",
                            entry_path
                        );
                        let disk_content = std::fs::read(&file_path)?;
                        if disk_content.len() == file.content().unwrap_or_default().len() {
                            assert_eq!(
                                disk_content,
                                file.content().unwrap_or_default(),
                                "Content mismatch for {:?}",
                                entry_path
                            );
                        } else {
                            // Earlier members of an RPM hardlink set have no payload
                            // bytes, while their header still reports the installed size.
                            assert!(
                                file.content.is_none() && file.metadata.size() > 0,
                                "Unexpected payload/content size mismatch for {:?}",
                                entry_path
                            );
                            assert_eq!(
                                disk_content.len() as u64,
                                file.metadata.size(),
                                "Installed size mismatch for {:?}",
                                entry_path
                            );
                        }
                    }
                    FileType::SymbolicLink => {
                        // On Unix, verify symlinks are created properly
                        #[cfg(unix)]
                        {
                            assert!(
                                file_path.exists() || file_path.symlink_metadata().is_ok(),
                                "Symlink {:?} should exist",
                                entry_path
                            );
                            let metadata = file_path.symlink_metadata()?;
                            assert!(
                                metadata.file_type().is_symlink(),
                                "Path {:?} should be a symlink",
                                entry_path
                            );
                        }
                        // On Windows, symlinks are only created if their target exists.
                        // Relative symlinks or symlinks to paths outside the extraction
                        // directory are silently skipped, so we don't verify them.
                    }
                    _ => {
                        // Other file types (device nodes, FIFOs, etc.) are not extracted
                    }
                }
            }
        }
        Ok(())
    }

    /// Helper function to verify that files(), get_file_entries(), and get_file_paths()
    /// all return the same entries. Returns files sorted in header order for fixture assertions.
    #[track_caller]
    fn assert_file_apis_consistent(
        package: &Package,
    ) -> Result<Vec<RpmFile<'_>>, Box<dyn std::error::Error>> {
        let mut files: Vec<RpmFile> = package.files()?.collect::<Result<Vec<_>, _>>()?;
        let metadata_entries = package.metadata.get_file_entries()?;
        let file_paths = package.metadata.get_file_paths()?;

        assert_eq!(
            files.len(),
            metadata_entries.len(),
            "files() should return {} entries (matching get_file_entries()), but got {}",
            metadata_entries.len(),
            files.len()
        );
        assert_eq!(
            file_paths.len(),
            metadata_entries.len(),
            "get_file_paths() should return {} entries (matching get_file_entries()), but got {}",
            metadata_entries.len(),
            file_paths.len()
        );

        for file in &files {
            let path = file.metadata.path();
            let index = metadata_entries
                .iter()
                .position(|entry| entry.path() == path)
                .unwrap_or_else(|| panic!("files() returned unexpected path {path:?}"));
            assert_eq!(file.metadata, metadata_entries[index]);
            assert!(file_paths.contains(&path));
        }

        files.sort_by_key(|file| {
            metadata_entries
                .iter()
                .position(|entry| entry.path() == file.metadata.path())
                .expect("file was checked above")
        });

        Ok(files)
    }

    /// Test file extraction for rpm-file-attrs package, verifying various file
    /// attributes (symlinks, different owners, capabilities, file flags).
    #[test]
    fn test_file_attrs() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::RPM_FILE_ATTRS)?;

        // Verify all three file APIs return consistent data and get files for content verification
        let files = assert_file_apis_consistent(&package)?;
        assert_eq!(files.len(), 26);

        // Extract package and verify extracted files match files() API results
        let temp_dir = tempfile::tempdir()?;
        let extract_path = temp_dir.path().join("rpm-file-attrs");
        package.extract(&extract_path)?;
        verify_extracted_files(&extract_path, &files)?;

        // File 0: /opt/rpm-file-attrs (directory)
        assert_eq!(
            files[0].metadata,
            FileEntry {
                dirname: Cow::from("/opt/"),
                basename: Cow::from("rpm-file-attrs"),
                mode: FileMode::dir(0o755),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[0].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: None,
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );

        // File 1: /opt/rpm-file-attrs/artifact
        assert_eq!(files[1].content().unwrap_or_default(), b"artifact\n");
        assert_eq!(
            files[1].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("artifact"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[1].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::ARTIFACT,
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[1].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );

        // File 2: /opt/rpm-file-attrs/config
        assert_eq!(files[2].content().unwrap_or_default(), b"config\n");
        assert_eq!(
            files[2].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("config"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[2].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::CONFIG,
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[2].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );

        // File 3: /opt/rpm-file-attrs/config_noreplace
        assert_eq!(
            files[3].content().unwrap_or_default(),
            b"config_noreplace\n"
        );
        assert_eq!(
            files[3].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("config_noreplace"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[3].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::CONFIG | FileFlags::NOREPLACE,
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[3].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );

        // File 4: /opt/rpm-file-attrs/different-owner-and-group
        assert_eq!(
            files[4].content().unwrap_or_default(),
            b"different-owner-and-group\n"
        );
        assert_eq!(
            files[4].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("different-owner-and-group"),
                mode: FileMode::regular(0o655),
                user: Cow::from("jane"),
                group: Cow::from("bob"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[4].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[4].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );

        // File 5: /opt/rpm-file-attrs/dir (directory)
        assert_eq!(
            files[5].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("dir"),
                mode: FileMode::dir(0o755),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[5].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: None,
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );

        // File 6: /opt/rpm-file-attrs/dir/normal
        assert_eq!(files[6].content().unwrap_or_default(), b"file-in-a-dir\n");
        assert_eq!(
            files[6].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/dir/"),
                basename: Cow::from("normal"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: files[6].content().unwrap_or_default().len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[6].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );

        // File 7: /opt/rpm-file-attrs/doc
        assert_eq!(files[7].content().unwrap_or_default(), b"doc\n");
        assert_eq!(
            files[7].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("doc"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 4,
                rdev: 0,
                flags: FileFlags::DOC,
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[7].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 8: /opt/rpm-file-attrs/empty_caps
        assert_eq!(files[8].content().unwrap_or_default(), b"empty_caps\n");
        assert_eq!(
            files[8].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("empty_caps"),
                mode: FileMode::regular(0o655),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 11,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[8].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("=")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 9: /opt/rpm-file-attrs/empty_caps2
        assert_eq!(files[9].content().unwrap_or_default(), b"empty_caps2\n");
        assert_eq!(
            files[9].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("empty_caps2"),
                mode: FileMode::regular(0o655),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 12,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[9].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("=")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 10: /opt/rpm-file-attrs/example-binary
        assert_eq!(files[10].content().unwrap_or_default(), b"example-binary\n");
        assert_eq!(
            files[10].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("example-binary"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 15,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[10].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 11: /opt/rpm-file-attrs/example-confidential-file
        assert_eq!(
            files[11].content().unwrap_or_default(),
            b"example-confidential-file\n"
        );
        assert_eq!(
            files[11].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("example-confidential-file"),
                mode: FileMode::regular(0o600),
                user: Cow::from("jane"),
                group: Cow::from("jane"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 26,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[11].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 12: /opt/rpm-file-attrs/ghost (ghost file - not in payload)
        assert_eq!(
            files[12].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("ghost"),
                mode: FileMode::regular(0),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 0,
                rdev: 0,
                flags: FileFlags::GHOST,
                digest: None,
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        assert_eq!(files[12].content().unwrap_or_default().len(), 0);

        // File 13: /opt/rpm-file-attrs/license
        assert_eq!(files[13].content().unwrap_or_default(), b"license\n");
        assert_eq!(
            files[13].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("license"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 8,
                rdev: 0,
                flags: FileFlags::LICENSE,
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[13].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 14: /opt/rpm-file-attrs/missingok
        assert_eq!(files[14].content().unwrap_or_default(), b"missingok\n");
        assert_eq!(
            files[14].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("missingok"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 10,
                rdev: 0,
                flags: FileFlags::MISSINGOK,
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[14].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 15: /opt/rpm-file-attrs/normal
        assert_eq!(files[15].content().unwrap_or_default(), b"normal\n");
        assert_eq!(
            files[15].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("normal"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 7,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[15].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 16: /opt/rpm-file-attrs/readme
        assert_eq!(files[16].content().unwrap_or_default(), b"readme\n");
        assert_eq!(
            files[16].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("readme"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 7,
                rdev: 0,
                flags: FileFlags::README,
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[16].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 17: /opt/rpm-file-attrs/symlink (symlink to normal)
        assert_eq!(files[17].content().unwrap_or_default(), b"normal");
        assert_eq!(
            files[17].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("symlink"),
                mode: FileMode::symbolic_link(0o777),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 6,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: None,
                caps: Some(Cow::from("")),
                linkto: Some(Cow::from("normal")),
                ima_signature: None,
            }
        );
        assert_eq!(files[17].content().unwrap_or_default(), b"normal");
        assert_eq!(files[17].content().unwrap_or_default().len(), 6);
        assert_eq!(files[17].metadata.size, 6);

        // File 18: /opt/rpm-file-attrs/symlink_dir (directory)
        assert_eq!(
            files[18].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("symlink_dir"),
                mode: FileMode::dir(0o755),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 0,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: None,
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        assert_eq!(files[18].content().unwrap_or_default().len(), 0);

        // File 19: /opt/rpm-file-attrs/symlink_dir/dir (symlink to ../dir)
        assert_eq!(files[19].content().unwrap_or_default(), b"../dir");
        assert_eq!(
            files[19].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/symlink_dir/"),
                basename: Cow::from("dir"),
                mode: FileMode::symbolic_link(0o777),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 6,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: None,
                caps: Some(Cow::from("")),
                linkto: Some(Cow::from("../dir")),
                ima_signature: None,
            }
        );
        assert_eq!(files[19].content().unwrap_or_default(), b"../dir");
        assert_eq!(files[19].content().unwrap_or_default().len(), 6);
        assert_eq!(files[19].metadata.size, 6);

        // File 20: /opt/rpm-file-attrs/verify_all
        assert_eq!(files[20].content().unwrap_or_default(), b"verify_all\n");
        assert_eq!(
            files[20].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("verify_all"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 11,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[20].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 21: /opt/rpm-file-attrs/verify_none
        assert_eq!(files[21].content().unwrap_or_default(), b"verify_none\n");
        assert_eq!(
            files[21].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("verify_none"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 12,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[21].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 22: /opt/rpm-file-attrs/verify_not
        assert_eq!(files[22].content().unwrap_or_default(), b"verify_not\n");
        assert_eq!(
            files[22].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("verify_not"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 11,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[22].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 23: /opt/rpm-file-attrs/verify_some
        assert_eq!(files[23].content().unwrap_or_default(), b"verify_some\n");
        assert_eq!(
            files[23].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("verify_some"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 12,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[23].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        // File 24: /opt/rpm-file-attrs/with_caps
        assert_eq!(files[24].content().unwrap_or_default(), b"with_caps\n");
        assert_eq!(
            files[24].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-attrs/"),
                basename: Cow::from("with_caps"),
                mode: FileMode::regular(0o655),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 10,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[24].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("cap_sys_ptrace,cap_sys_admin=ep")),
                linkto: None,
                ima_signature: None,
            }
        );

        // File 25: /usr/lib/sysusers.d/rpm-file-attrs.conf
        let expected_sysusers = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/assets/SOURCES/rpm-file-attrs-sysusers.conf"
        ));
        assert_eq!(files[25].content().unwrap_or_default(), expected_sysusers);
        assert_eq!(
            files[25].metadata,
            FileEntry {
                dirname: Cow::from("/usr/lib/sysusers.d/"),
                basename: Cow::from("rpm-file-attrs.conf"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: expected_sysusers.len() as u64,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[25].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: Some(Cow::from("")),
                linkto: None,
                ima_signature: None,
            }
        );
        Ok(())
    }

    /// Test file extraction for rpm-file-types package, focusing on unusual file
    /// names (spaces, special characters) and binary content (PNG image).
    #[test]
    fn test_file_types() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::RPM_FILE_TYPES)?;

        // Verify all three file APIs return consistent data and get files for content verification
        let files = assert_file_apis_consistent(&package)?;
        assert_eq!(files.len(), 3);

        // Extract package and verify extracted files match files() API results
        let temp_dir = tempfile::tempdir()?;
        let extract_path = temp_dir.path().join("rpm-file-types");
        package.extract(&extract_path)?;
        verify_extracted_files(&extract_path, &files)?;

        // Load expected file contents from source files
        let expected_empty = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/assets/SOURCES/empty_file"
        ));
        let expected_spaces = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/assets/SOURCES/file with spaces & special (chars).txt"
        ));
        let expected_png = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/assets/SOURCES/rpm-rs-logo.png"
        ));

        // File 0: /opt/rpm-file-types/empty_file
        assert_eq!(
            files[0].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-types/"),
                basename: Cow::from("empty_file"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 0,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[0].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );
        assert_eq!(files[0].content().unwrap_or_default(), expected_empty);
        assert_eq!(files[0].content().unwrap_or_default().len(), 0);
        assert_eq!(files[0].metadata.size, 0);
        assert!(files[0].has_payload());

        // File 1: /opt/rpm-file-types/file with spaces & special (chars).txt
        assert_eq!(
            files[1].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-types/"),
                basename: Cow::from("file with spaces & special (chars).txt"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 31,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[1].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );
        assert_eq!(files[1].content().unwrap_or_default(), expected_spaces);
        assert_eq!(
            files[1].content().unwrap_or_default().len(),
            expected_spaces.len()
        );
        assert_eq!(files[1].metadata.size, expected_spaces.len() as u64);
        assert_eq!(files[1].content().unwrap_or_default().len(), 31);

        // File 2: /opt/rpm-file-types/rpm-rs-logo.png (binary content)
        assert_eq!(
            files[2].metadata,
            FileEntry {
                dirname: Cow::from("/opt/rpm-file-types/"),
                basename: Cow::from("rpm-rs-logo.png"),
                mode: FileMode::regular(0o644),
                user: Cow::from("root"),
                group: Cow::from("root"),
                language: Some(Cow::from("")),
                modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                size: 2017,
                rdev: 0,
                flags: FileFlags::empty(),
                digest: Some(FileDigest {
                    digest: Cow::from(calculate_sha256(files[2].content().unwrap_or_default())),
                    algo: DigestAlgorithm::Sha2_256,
                }),
                caps: None,
                linkto: None,
                ima_signature: None,
            }
        );
        assert_eq!(files[2].content().unwrap_or_default(), expected_png);
        assert_eq!(
            files[2].content().unwrap_or_default().len(),
            expected_png.len()
        );
        assert_eq!(files[2].metadata.size, expected_png.len() as u64);
        assert_eq!(files[2].content().unwrap_or_default().len(), 2017);
        // Verify PNG magic bytes
        assert_eq!(
            &files[2].content().unwrap_or_default()[0..8],
            b"\x89PNG\r\n\x1a\n"
        );

        Ok(())
    }

    /// Inspect special-file payload records but do not create special filesystem objects.
    #[test]
    fn test_special_files_are_not_extracted() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::RPM_SPECIAL_FILES)?;
        let files = assert_file_apis_consistent(&package)?;

        assert_eq!(files.len(), 3);
        assert!(files.iter().all(|file| {
            file.has_payload() && file.content().is_some_and(|content| content.is_empty())
        }));

        let temp_dir = tempfile::tempdir()?;
        let extract_path = temp_dir.path().join("rpm-special-files");
        package.extract(&extract_path)?;

        assert!(extract_path.join("dev").is_dir());
        assert!(extract_path.join("run").is_dir());
        for path in [
            "dev/rpm-special-files-null",
            "dev/rpm-special-files-loop",
            "run/rpm-special-files.fifo",
        ] {
            assert!(
                extract_path.join(path).symlink_metadata().is_err(),
                "special file {path} should not be extracted"
            );
        }

        Ok(())
    }

    /// Test file extraction for rpm-empty package (no files).
    #[test]
    fn test_empty_package() -> Result<(), Box<dyn std::error::Error>> {
        let v4 = Package::open(pkgs::v4::RPM_EMPTY)?;
        let v6 = Package::open(pkgs::v6::RPM_EMPTY)?;

        for package in [&v4, &v6] {
            // Verify all three file APIs return consistent data
            let files = assert_file_apis_consistent(package)?;
            assert_eq!(files.len(), 0);
        }

        Ok(())
    }

    /// Test file extraction for rpm-empty source package (contains rpm-empty.spec).
    #[test]
    fn test_empty_source_package() -> Result<(), Box<dyn std::error::Error>> {
        let v4 = Package::open(pkgs::v4::src::RPM_EMPTY_SRC)?;
        let v6 = Package::open(pkgs::v6::src::RPM_EMPTY_SRC)?;

        for package in [&v4, &v6] {
            // Verify all three file APIs return consistent data and get files for content verification
            let files = assert_file_apis_consistent(package)?;
            assert_eq!(files.len(), 1);

            // File 0: rpm-empty.spec
            assert_eq!(
                files[0].metadata,
                FileEntry {
                    dirname: Cow::from(""),
                    basename: Cow::from("rpm-empty.spec"),
                    mode: FileMode::regular(0o644),
                    user: Cow::from("root"),
                    group: Cow::from("root"),
                    language: Some(Cow::from("")),
                    modified_at: Timestamp(FIXTURE_SOURCE_DATE),
                    size: 162,
                    rdev: 0,
                    flags: FileFlags::SPECFILE,
                    digest: Some(FileDigest {
                        digest: Cow::from(calculate_sha256(files[0].content().unwrap_or_default())),
                        algo: DigestAlgorithm::Sha2_256,
                    }),
                    caps: None,
                    linkto: None,
                    ima_signature: None,
                }
            );
            assert_eq!(files[0].metadata.size, 162);
            assert_eq!(files[0].content().unwrap_or_default().len(), 162);

            // Verify spec file content contains expected fields
            let spec_content = std::str::from_utf8(&files[0].content().unwrap_or_default())?;
            assert!(spec_content.contains("Name:           rpm-empty"));
            assert!(spec_content.contains("Version:        0"));
            assert!(spec_content.contains("License:        LGPL"));
        }

        Ok(())
    }

    /// Test that PackageReader produces the same files (including ghosts) as
    /// Package::files(), without loading the payload into memory upfront.
    #[test]
    fn test_package_reader_matches_files_api() -> Result<(), Box<dyn std::error::Error>> {
        for path in [
            pkgs::v4::RPM_BASIC,
            pkgs::v6::RPM_BASIC,
            pkgs::v6::RPM_FILE_ATTRS,
            pkgs::v6::RPM_FILE_TYPES,
            pkgs::v6::RPM_SPECIAL_FILES,
            pkgs::v6::RPM_HARDLINKS,
        ] {
            let package = Package::open(path)?;
            let expected: Vec<RpmFile> = package.files()?.collect::<Result<_, _>>()?;

            let mut reader = PackageReader::open(path)?;
            let mut actual = Vec::new();

            while let Some(mut file) = reader.next_file()? {
                let mut content = Vec::new();
                file.read_to_end(&mut content)?;
                actual.push((file.metadata.path().to_owned(), content, file.has_payload()));
            }

            assert_eq!(
                actual.len(),
                expected.len(),
                "file count mismatch for {path}"
            );
            for (i, ((actual_path, actual_content, actual_has_payload), expected_file)) in
                actual.iter().zip(&expected).enumerate()
            {
                assert_eq!(
                    actual_path,
                    &expected_file.metadata.path(),
                    "path mismatch at index {i}"
                );
                assert_eq!(
                    actual_content,
                    expected_file.content.as_deref().unwrap_or_default(),
                    "content mismatch for {}",
                    actual_path.display()
                );
                assert_eq!(
                    *actual_has_payload,
                    expected_file.has_payload(),
                    "payload presence mismatch for {}",
                    actual_path.display()
                );
            }
        }
        Ok(())
    }

    /// Test that, should a ghost record exist in the payload, it is emitted once
    /// without content and doesn't corrupt additional reading of files.
    ///
    /// This is a regression test for rare buggy (generally old) RPMs which include
    /// entries in the archive for ghost files.
    #[test]
    fn test_ghost_record_in_payload() -> Result<(), Box<dyn std::error::Error>> {
        let mut package = Package::open(pkgs::v4::RPM_BASIC)?;
        let ghost_bytes = b"unexpected ghost content";
        let regular_size = usize::try_from(
            package
                .metadata
                .find_file_entry(Path::new("/usr/bin/rpm-basic"))?
                .expect("rpm-basic fixture has a regular file")
                .size(),
        )?;
        let regular_bytes = vec![b'x'; regular_size];
        package.payload = {
            let mut buf = Vec::new();
            let mut ghost = CpioBuilder::new("./var/log/rpm-basic/basic.log")
                .mode(0o100644)
                .write_cpio(buf, ghost_bytes.len() as u32);
            ghost.write_all(ghost_bytes)?;
            buf = ghost.finish()?;

            let mut regular = CpioBuilder::new("./usr/bin/rpm-basic")
                .mode(0o100755)
                .write_cpio(buf, regular_bytes.len() as u32);
            regular.write_all(&regular_bytes)?;
            buf = regular.finish()?;
            trailer(buf)?
        };

        // check that iteration works properly
        let files: Vec<RpmFile> = package.files()?.collect::<Result<_, _>>()?;
        assert_eq!(files.len(), 2);

        assert_eq!(files[0].metadata.basename(), "basic.log");
        assert!(!files[0].has_payload());
        assert_eq!(files[0].content(), None);

        assert_eq!(files[1].metadata.basename(), "rpm-basic");
        assert!(files[1].has_payload());
        assert_eq!(files[1].content(), Some(regular_bytes.as_slice()));

        // check that extraction works properly
        let temp_dir = tempfile::tempdir()?;
        let extract_path = temp_dir.path().join("extracted");
        package.extract(&extract_path)?;
        assert!(!extract_path.join("var/log/rpm-basic/basic.log").exists());
        assert_eq!(
            std::fs::read(extract_path.join("usr/bin/rpm-basic"))?,
            regular_bytes
        );

        // check that streaming package parsing works properly
        let mut bytes = Vec::new();
        package.write(&mut bytes)?;
        let input = std::io::BufReader::new(std::io::Cursor::new(bytes));
        let mut reader = PackageReader::parse(input)?;

        let mut content = Vec::new();
        {
            let mut ghost = reader.next_file()?.expect("legacy ghost record");
            assert_eq!(ghost.metadata.basename(), "basic.log");
            assert!(!ghost.has_payload());
            ghost.read_to_end(&mut content)?;
            assert!(content.is_empty());
            ghost.finish()?;
        }

        {
            let mut regular = reader.next_file()?.expect("file after ghost record");
            assert_eq!(regular.metadata.basename(), "rpm-basic");
            assert!(regular.has_payload());
            regular.read_to_end(&mut content)?;
            regular.finish()?;
        }
        assert_eq!(content, regular_bytes);
        assert!(reader.next_file()?.is_none());
        Ok(())
    }

    /// Test that dropping a StreamingRpmFile before fully reading it still allows
    /// reading the subsequent file correctly (unread bytes are drained on drop).
    #[test]
    fn test_package_reader_partial_read_then_drop() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::RPM_BASIC)?;
        let expected: Vec<RpmFile> = package.files()?.collect::<Result<_, _>>()?;

        let mut reader = PackageReader::open(pkgs::v6::RPM_BASIC)?;

        // Drop the first file without reading it — drain must happen automatically.
        let _ = reader.next_file()?.expect("first file");

        // The second file must still be readable and correct.
        let mut second = reader.next_file()?.expect("second file");
        let mut content = Vec::new();
        second.read_to_end(&mut content)?;

        assert_eq!(content, expected[1].content.as_deref().unwrap_or_default());
        Ok(())
    }

    /// Test that StreamingRpmFile::finish() propagates drain errors and that
    /// ghost files (reader == None) are handled correctly.
    #[test]
    fn test_package_reader_finish_and_ghost() -> Result<(), Box<dyn std::error::Error>> {
        let package = Package::open(pkgs::v6::RPM_BASIC)?;
        let expected: Vec<RpmFile> = package.files()?.collect::<Result<_, _>>()?;
        let ghost_count = expected
            .iter()
            .filter(|f| f.metadata.flags().contains(FileFlags::GHOST))
            .count();
        assert!(ghost_count > 0, "fixture must have at least one ghost file");
        assert!(
            expected
                .iter()
                .filter(|f| f.metadata.flags().contains(FileFlags::GHOST))
                .all(|f| !f.has_payload())
        );

        let mut reader = PackageReader::open(pkgs::v6::RPM_BASIC)?;
        let mut ghost_seen = 0usize;
        let mut i = 0usize;

        while let Some(mut file) = reader.next_file()? {
            if file.metadata.flags().contains(FileFlags::GHOST) {
                // Ghost files: read returns 0 bytes immediately.
                let mut buf = Vec::new();
                file.read_to_end(&mut buf)?;
                assert!(buf.is_empty(), "ghost file must have empty content");
                assert!(!file.has_payload());
                // Explicit finish on a ghost file must be a no-op.
                file.finish()?;
                ghost_seen += 1;
            } else {
                // Use explicit finish() instead of drop for non-ghost files.
                let mut buf = Vec::new();
                file.read_to_end(&mut buf)?;
                assert_eq!(file.has_payload(), expected[i].has_payload());
                assert_eq!(buf, expected[i].content.as_deref().unwrap_or_default());
                file.finish()?;
            }
            i += 1;
        }

        assert_eq!(ghost_seen, ghost_count);
        Ok(())
    }

    /// Streaming a decompressed package yields the same files as the in-memory API.
    #[test]
    #[cfg(feature = "zstd-compression")]
    fn test_package_reader_after_decompress_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let mut package = Package::open(pkgs::v6::compressed::RPM_BASIC_ZSTD)?;
        let expected: Vec<_> = package
            .files()?
            .map(|r| r.map(|f| (f.metadata.path().to_owned(), f.content)))
            .collect::<Result<_, _>>()?;

        package.decompress_payload()?;

        let mut buf = Vec::new();
        package.write(&mut buf)?;

        let mut reader = PackageReader::parse(std::io::BufReader::new(std::io::Cursor::new(buf)))?;
        let mut actual = Vec::new();
        while let Some(mut file) = reader.next_file()? {
            let mut content = Vec::new();
            file.read_to_end(&mut content)?;
            actual.push((file.metadata.path().to_owned(), content));
            file.finish()?;
        }

        assert_eq!(actual.len(), expected.len());
        for (i, (path, content)) in actual.iter().enumerate() {
            assert_eq!(*path, expected[i].0);
            assert_eq!(*content, expected[i].1.as_deref().unwrap_or_default());
        }
        Ok(())
    }
}
