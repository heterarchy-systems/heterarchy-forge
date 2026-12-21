//! Bounded Forge-owned preparation for explicitly scoped multi-repository inputs.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use forge_domain::{
    DagRunId, DagRunScopedRepository, DagRunScopedSource, GitCommitId, WorkspaceRelativePath,
};

use super::DagRunWorkspaceError;
use crate::ExistingWorkspaceStateLayout;
use crate::dag_git_store::{
    PinnedBaseline, commit_manifest_from_dir, encode_hex, scan_tree_entries, write_atomic_file,
};
use crate::git_safety::{GitProcessSpec, run_bounded_git_process};

const SOURCE_MANIFEST_NAME: &str = "source-scope.manifest";
const SOURCE_MANIFEST_VERSION: &str = "1";
const MAX_SOURCE_FILES: usize = 4_096;
const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SOURCE_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_GIT_LIST_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ScopedSourceManifest {
    pub(super) scope: DagRunScopedSource,
    pub(super) repository_anchors: Vec<[u8; 32]>,
    pub(super) tree_blake3: String,
}

pub(super) fn source_manifest_path(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
) -> PathBuf {
    super::manifests::dag_run_metadata_dir(layout, dag_run_id).join(SOURCE_MANIFEST_NAME)
}

pub(super) fn read_source_manifest(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    tree_blake3: &str,
) -> Result<Option<ScopedSourceManifest>, DagRunWorkspaceError> {
    let path = source_manifest_path(layout, dag_run_id);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(DagRunWorkspaceError::Io {
                context: "statting scoped source manifest",
                source,
            });
        }
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_SOURCE_MANIFEST_BYTES
    {
        return Err(source_corrupt(
            &path,
            "scoped source manifest is not a bounded regular file",
        ));
    }
    let bytes = fs::read(&path).map_err(|source| DagRunWorkspaceError::Io {
        context: "reading scoped source manifest",
        source,
    })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != metadata.len() {
        return Err(source_corrupt(
            &path,
            "scoped source manifest changed while reading",
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| source_corrupt(&path, "scoped source manifest is not UTF-8"))?;
    parse_source_manifest(&path, &text, dag_run_id, tree_blake3).map(Some)
}

pub(super) fn write_source_manifest(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    source: &ScopedSourceManifest,
) -> Result<(), DagRunWorkspaceError> {
    write_atomic_file(
        &source_manifest_path(layout, dag_run_id),
        &encode_source_manifest(dag_run_id, source),
    )
    .map_err(Into::into)
}

pub(super) fn verify_source_unchanged(
    layout: &ExistingWorkspaceStateLayout,
    source: &ScopedSourceManifest,
) -> Result<(), DagRunWorkspaceError> {
    let workspace_root =
        fs::canonicalize(layout.workspace_root()).map_err(|source| DagRunWorkspaceError::Io {
            context: "canonicalizing workspace for scoped source validation",
            source,
        })?;
    let workspace_device = directory_device(&workspace_root)?;
    for (repository, expected_anchor) in source
        .scope
        .repositories()
        .iter()
        .zip(source.repository_anchors.iter())
    {
        let scan = scan_repository(
            &workspace_root,
            workspace_device,
            repository,
            None,
            &BTreeSet::new(),
            &mut SourceBounds::default(),
        );
        let (_, anchor, _) = match scan {
            Err(DagRunWorkspaceError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Err(DagRunWorkspaceError::ScopedSourceChanged);
            }
            result => result?,
        };
        if &anchor != expected_anchor {
            return Err(DagRunWorkspaceError::ScopedSourceChanged);
        }
    }
    Ok(())
}

/// Fingerprint the selected source while excluding only paths that a durable
/// candidate settlement journal has already bound to exact pre/postimages.
/// Repository HEAD, Git index, declared source-path inventory, and every other
/// selected file remain part of the fingerprint.
pub(super) fn unaffected_source_digest(
    layout: &ExistingWorkspaceStateLayout,
    source: &ScopedSourceManifest,
    approved_paths: &[String],
) -> Result<[u8; 32], DagRunWorkspaceError> {
    let workspace_root =
        fs::canonicalize(layout.workspace_root()).map_err(|source| DagRunWorkspaceError::Io {
            context: "canonicalizing Workspace for candidate settlement source validation",
            source,
        })?;
    let workspace_device = directory_device(&workspace_root)?;
    let excluded_paths = approved_paths
        .iter()
        .map(|path| WorkspaceRelativePath::new(PathBuf::from(path)))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(|_| DagRunWorkspaceError::CandidateSettlementApprovalMismatch)?;

    let mut digest = blake3::Hasher::new();
    digest.update(b"heterarchy-forge:dag-run-candidate-unaffected-source:v1\0");
    digest.update(&source.scope.digest());
    for path in approved_paths {
        digest.update(&u64::try_from(path.len()).unwrap_or(u64::MAX).to_be_bytes());
        digest.update(path.as_bytes());
    }

    let mut bounds = SourceBounds::default();
    for repository in source.scope.repositories() {
        let (_, anchor, _) = scan_repository(
            &workspace_root,
            workspace_device,
            repository,
            None,
            &excluded_paths,
            &mut bounds,
        )?;
        digest.update(&anchor);
    }
    Ok(*digest.finalize().as_bytes())
}

pub(super) fn prepare_scoped_baseline(
    layout: &ExistingWorkspaceStateLayout,
    dag_run_id: DagRunId,
    observed_at: forge_domain::TimestampMillis,
    scope: &DagRunScopedSource,
) -> Result<(PinnedBaseline, ScopedSourceManifest), DagRunWorkspaceError> {
    let workspace_root =
        fs::canonicalize(layout.workspace_root()).map_err(|source| DagRunWorkspaceError::Io {
            context: "canonicalizing workspace for scoped source preparation",
            source,
        })?;
    let workspace_device = directory_device(&workspace_root)?;
    let stage_parent = super::manifests::dag_run_metadata_dir(layout, dag_run_id);
    fs::create_dir_all(&stage_parent).map_err(|source| DagRunWorkspaceError::Io {
        context: "creating scoped source staging parent",
        source,
    })?;
    let stage_root = stage_parent.join(format!(
        ".scoped-source.staging.{}.{}",
        std::process::id(),
        crate::dag_git_store::next_staging_nonce()
    ));
    fs::create_dir(&stage_root).map_err(|source| DagRunWorkspaceError::Io {
        context: "creating scoped source staging tree",
        source,
    })?;
    let stage_guard = ScopedStageGuard(stage_root.clone());

    let mut bounds = SourceBounds::default();
    let mut repository_anchors = Vec::with_capacity(scope.repositories().len());
    for repository in scope.repositories() {
        let (_, anchor, _) = scan_repository(
            &workspace_root,
            workspace_device,
            repository,
            Some(&stage_root),
            &BTreeSet::new(),
            &mut bounds,
        )?;
        repository_anchors.push(anchor);
    }
    if bounds.file_count == 0 {
        return Err(DagRunWorkspaceError::InvalidScopedSource {
            reason: "scoped source contains no eligible files",
        });
    }

    let manifest = scan_tree_entries(&stage_root)?;
    if manifest.entries.len() != bounds.file_count {
        return Err(DagRunWorkspaceError::CorruptManifest {
            path: stage_root.clone(),
            reason: "scoped source staging file count changed",
        });
    }
    let base_ref = super::manifests::dag_run_base_ref(dag_run_id);
    let base_commit_oid = commit_manifest_from_dir(
        layout,
        &stage_root,
        &manifest,
        &[],
        Some(&base_ref),
        &format!("forge dag-run scoped baseline {dag_run_id}"),
        observed_at,
    )?;
    let pinned = PinnedBaseline {
        base_commit_oid,
        manifest,
    };
    let source = ScopedSourceManifest {
        scope: scope.clone(),
        repository_anchors,
        tree_blake3: pinned.manifest.tree_blake3.clone(),
    };
    write_source_manifest(layout, dag_run_id, &source)?;
    drop(stage_guard);
    Ok((pinned, source))
}

fn scan_repository(
    workspace_root: &Path,
    workspace_device: u64,
    repository: &DagRunScopedRepository,
    stage_root: Option<&Path>,
    excluded_paths: &BTreeSet<WorkspaceRelativePath>,
    bounds: &mut SourceBounds,
) -> Result<(PathBuf, [u8; 32], usize), DagRunWorkspaceError> {
    let repo_relative = repository.root().as_path();
    let canonical_repo =
        canonical_repository_root(workspace_root, workspace_device, repository, bounds)?;
    let index = git_bytes(
        &canonical_repo,
        &["ls-files", "--stage", "-z"],
        None,
        MAX_GIT_LIST_BYTES,
        false,
    )?;
    let (mut tracked, tracked_names) = parse_tracked_paths(repo_relative, &index.stdout, bounds)?;
    if tracked.len() > MAX_SOURCE_FILES {
        return Err(DagRunWorkspaceError::InvalidScopedSource {
            reason: "tracked source file count exceeds the snapshot bound",
        });
    }
    tracked.sort();
    let untracked = scoped_untracked_paths(repository, &tracked_names, bounds)?;
    verify_not_ignored(&canonical_repo, repo_relative, &untracked)?;

    let mut anchor = repository_anchor(repository, repo_relative, &index.stdout)?;
    let initial_files = bounds.file_count;
    let capture = ScopedSourceCapture {
        workspace_root,
        canonical_repo: &canonical_repo,
        repo_relative,
        stage_root,
    };
    for path in tracked.iter().chain(untracked.iter()) {
        if excluded_paths.contains(path) {
            anchor_excluded_file_state(&mut anchor, path);
            continue;
        }
        let required = untracked.binary_search(path).is_ok();
        capture.capture(path, required, bounds, &mut anchor)?;
    }
    ensure_repository_head(&canonical_repo, repository.expected_head())?;
    Ok((
        canonical_repo,
        *anchor.finalize().as_bytes(),
        bounds.file_count - initial_files,
    ))
}

fn canonical_repository_root(
    workspace_root: &Path,
    workspace_device: u64,
    repository: &DagRunScopedRepository,
    bounds: &mut SourceBounds,
) -> Result<PathBuf, DagRunWorkspaceError> {
    let repo_relative = repository.root().as_path();
    if is_denied_path(repo_relative) {
        return Err(DagRunWorkspaceError::InvalidScopedSource {
            reason: "repository root is a protected control, secret, or cache path",
        });
    }
    add_source_path_bytes(bounds, repo_relative.as_os_str().as_encoded_bytes().len())?;
    let repo_path = workspace_root.join(repo_relative);
    let canonical_repo = fs::canonicalize(&repo_path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            DagRunWorkspaceError::InvalidScopedSource {
                reason: "repository root does not exist",
            }
        } else {
            DagRunWorkspaceError::Io {
                context: "canonicalizing scoped repository root",
                source,
            }
        }
    })?;
    if canonical_repo != repo_path || directory_device(&canonical_repo)? != workspace_device {
        return Err(DagRunWorkspaceError::InvalidScopedSource {
            reason: "repository root escapes the Workspace or crosses a device boundary",
        });
    }
    let git_metadata = fs::symlink_metadata(canonical_repo.join(".git")).map_err(|_| {
        DagRunWorkspaceError::InvalidScopedSource {
            reason: "repository root must own a real .git directory",
        }
    })?;
    if !git_metadata.is_dir() || git_metadata.file_type().is_symlink() {
        return Err(DagRunWorkspaceError::InvalidScopedSource {
            reason: "Gitfiles, worktrees, submodules, and symlink roots are unsupported",
        });
    }
    let top_level = git_text(&canonical_repo, &["rev-parse", "--show-toplevel"])?;
    let top_level = fs::canonicalize(top_level.trim()).map_err(|_| {
        DagRunWorkspaceError::InvalidScopedSource {
            reason: "Git did not return a canonical repository root",
        }
    })?;
    if top_level != canonical_repo {
        return Err(DagRunWorkspaceError::InvalidScopedSource {
            reason: "listed path is not the canonical Git repository root",
        });
    }
    let observed_head = parse_commit_id(&git_text(
        &canonical_repo,
        &["rev-parse", "--verify", "HEAD^{commit}"],
    )?)?;
    if observed_head != repository.expected_head() {
        return Err(DagRunWorkspaceError::InvalidScopedSource {
            reason: "repository HEAD changed from the declared baseline",
        });
    }
    Ok(canonical_repo)
}

fn parse_tracked_paths(
    repo_relative: &Path,
    index: &[u8],
    bounds: &mut SourceBounds,
) -> Result<(Vec<WorkspaceRelativePath>, BTreeSet<WorkspaceRelativePath>), DagRunWorkspaceError> {
    let mut tracked = Vec::new();
    let mut tracked_names = BTreeSet::new();
    for record in index
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
    {
        let Some(tab) = record.iter().position(|byte| *byte == b'\t') else {
            return Err(DagRunWorkspaceError::InvalidScopedSource {
                reason: "Git returned an invalid index entry",
            });
        };
        let header = std::str::from_utf8(&record[..tab]).map_err(|_| {
            DagRunWorkspaceError::InvalidScopedSource {
                reason: "Git returned an invalid index header",
            }
        })?;
        let mut fields = header.split(' ');
        let mode = fields.next().unwrap_or_default();
        let _object = fields.next().unwrap_or_default();
        let stage = fields.next().unwrap_or_default();
        if fields.next().is_some() || stage != "0" || !matches!(mode, "100644" | "100755") {
            return Err(DagRunWorkspaceError::InvalidScopedSource {
                reason: "conflicted, symlink, or submodule index entries are unsupported",
            });
        }
        let relative = std::str::from_utf8(&record[tab + 1..]).map_err(|_| {
            DagRunWorkspaceError::InvalidScopedSource {
                reason: "Git source paths must be UTF-8",
            }
        })?;
        let path = WorkspaceRelativePath::new(repo_relative.join(relative)).map_err(|_| {
            DagRunWorkspaceError::InvalidScopedSource {
                reason: "Git returned a path outside the listed repository",
            }
        })?;
        if is_denied_path(path.as_path()) {
            continue;
        }
        if !tracked_names.insert(path.clone()) {
            return Err(DagRunWorkspaceError::InvalidScopedSource {
                reason: "Git returned duplicate tracked paths",
            });
        }
        add_source_path_bytes(bounds, path.as_path().as_os_str().as_encoded_bytes().len())?;
        bounds.source_path_count = bounds
            .source_path_count
            .checked_add(1)
            .ok_or(DagRunWorkspaceError::ScopedSourceBounds)?;
        if bounds.source_path_count > MAX_SOURCE_FILES {
            return Err(DagRunWorkspaceError::ScopedSourceBounds);
        }
        tracked.push(path);
    }
    Ok((tracked, tracked_names))
}

fn scoped_untracked_paths(
    repository: &DagRunScopedRepository,
    tracked_names: &BTreeSet<WorkspaceRelativePath>,
    bounds: &mut SourceBounds,
) -> Result<Vec<WorkspaceRelativePath>, DagRunWorkspaceError> {
    let mut untracked = repository.untracked_paths().to_vec();
    untracked.sort();
    for path in &untracked {
        if is_denied_path(path.as_path()) || tracked_names.contains(path) {
            return Err(DagRunWorkspaceError::InvalidScopedSource {
                reason: "untracked path is protected, ignored, or already tracked",
            });
        }
        add_source_path_bytes(bounds, path.as_path().as_os_str().as_encoded_bytes().len())?;
        bounds.source_path_count = bounds
            .source_path_count
            .checked_add(1)
            .ok_or(DagRunWorkspaceError::ScopedSourceBounds)?;
        if bounds.source_path_count > MAX_SOURCE_FILES {
            return Err(DagRunWorkspaceError::ScopedSourceBounds);
        }
    }
    Ok(untracked)
}

fn repository_anchor(
    repository: &DagRunScopedRepository,
    repo_relative: &Path,
    index: &[u8],
) -> Result<blake3::Hasher, DagRunWorkspaceError> {
    let mut anchor = blake3::Hasher::new();
    anchor.update(b"heterarchy-forge:dag-run-scoped-repository-anchor:v1\n");
    anchor.update(
        repo_relative
            .to_str()
            .ok_or(DagRunWorkspaceError::InvalidScopedSource {
                reason: "repository root must be UTF-8",
            })?
            .as_bytes(),
    );
    anchor.update(repository.expected_head().object_id().as_bytes());
    anchor.update(index);
    Ok(anchor)
}

fn ensure_repository_head(
    repository_root: &Path,
    expected_head: GitCommitId,
) -> Result<(), DagRunWorkspaceError> {
    let observed_head = parse_commit_id(&git_text(
        repository_root,
        &["rev-parse", "--verify", "HEAD^{commit}"],
    )?)?;
    if observed_head != expected_head {
        return Err(DagRunWorkspaceError::ScopedSourceChanged);
    }
    Ok(())
}

struct ScopedSourceCapture<'a> {
    workspace_root: &'a Path,
    canonical_repo: &'a Path,
    repo_relative: &'a Path,
    stage_root: Option<&'a Path>,
}

impl ScopedSourceCapture<'_> {
    fn capture(
        &self,
        workspace_relative: &WorkspaceRelativePath,
        required: bool,
        bounds: &mut SourceBounds,
        anchor: &mut blake3::Hasher,
    ) -> Result<(), DagRunWorkspaceError> {
        let Some((source_path, before)) =
            self.inspect_source_file(workspace_relative, required, anchor)?
        else {
            return Ok(());
        };
        let next_bytes = bounds
            .total_bytes
            .checked_add(before.len())
            .ok_or(DagRunWorkspaceError::ScopedSourceBounds)?;
        let next_files = bounds
            .file_count
            .checked_add(1)
            .ok_or(DagRunWorkspaceError::ScopedSourceBounds)?;
        if next_bytes > MAX_SOURCE_BYTES || next_files > MAX_SOURCE_FILES {
            return Err(DagRunWorkspaceError::ScopedSourceBounds);
        }
        let content = Self::read_stable_source_file(&source_path, &before)?;
        bounds.total_bytes = next_bytes;
        bounds.file_count = next_files;
        let mode = source_mode(&before);
        anchor_file_state(anchor, workspace_relative, 1, mode, &content);
        self.materialize_source_file(workspace_relative, mode, &content)?;
        Ok(())
    }

    fn inspect_source_file(
        &self,
        workspace_relative: &WorkspaceRelativePath,
        required: bool,
        anchor: &mut blake3::Hasher,
    ) -> Result<Option<(PathBuf, fs::Metadata)>, DagRunWorkspaceError> {
        let relative_to_repo = workspace_relative
            .as_path()
            .strip_prefix(self.repo_relative)
            .map_err(|_| DagRunWorkspaceError::InvalidScopedSource {
                reason: "input path is outside its repository root",
            })?;
        let source_path = self.workspace_root.join(workspace_relative.as_path());
        let components = relative_to_repo.components().count();
        let mut cursor = self.canonical_repo.to_path_buf();
        for (index, component) in relative_to_repo.components().enumerate() {
            let std::path::Component::Normal(name) = component else {
                return Err(DagRunWorkspaceError::InvalidScopedSource {
                    reason: "input path contains non-normal components",
                });
            };
            cursor.push(name);
            let metadata = match fs::symlink_metadata(&cursor) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
                    anchor_file_state(anchor, workspace_relative, 0, 0, &[]);
                    return Ok(None);
                }
                Err(source) => {
                    return Err(DagRunWorkspaceError::Io {
                        context: "statting scoped source file",
                        source,
                    });
                }
            };
            if metadata.file_type().is_symlink() || (index + 1 < components && !metadata.is_dir()) {
                return Err(DagRunWorkspaceError::UnsupportedWorkspaceEntry {
                    path: workspace_relative.as_path().display().to_string(),
                });
            }
        }
        if fs::canonicalize(&source_path).map_err(|source| DagRunWorkspaceError::Io {
            context: "canonicalizing scoped source file",
            source,
        })? != source_path
        {
            return Err(DagRunWorkspaceError::UnsupportedWorkspaceEntry {
                path: workspace_relative.as_path().display().to_string(),
            });
        }
        let before =
            fs::symlink_metadata(&source_path).map_err(|source| DagRunWorkspaceError::Io {
                context: "statting scoped source file",
                source,
            })?;
        if !before.is_file() {
            return Err(DagRunWorkspaceError::UnsupportedWorkspaceEntry {
                path: workspace_relative.as_path().display().to_string(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if before.dev() != directory_device(self.canonical_repo)? || before.nlink() > 1 {
                return Err(DagRunWorkspaceError::UnsupportedWorkspaceEntry {
                    path: workspace_relative.as_path().display().to_string(),
                });
            }
        }
        if before.len() > crate::dag_git_store::MAX_HASHED_FILE_BYTES {
            return Err(DagRunWorkspaceError::UnsupportedWorkspaceEntry {
                path: workspace_relative.as_path().display().to_string(),
            });
        }
        Ok(Some((source_path, before)))
    }

    fn read_stable_source_file(
        source_path: &Path,
        before: &fs::Metadata,
    ) -> Result<Vec<u8>, DagRunWorkspaceError> {
        let mut file = OpenOptions::new()
            .read(true)
            .open(source_path)
            .map_err(|source| DagRunWorkspaceError::Io {
                context: "opening scoped source file",
                source,
            })?;
        let opened = file.metadata().map_err(|source| DagRunWorkspaceError::Io {
            context: "observing opened scoped source file",
            source,
        })?;
        if !same_file(before, &opened) {
            return Err(DagRunWorkspaceError::ScopedSourceChanged);
        }
        let capacity =
            usize::try_from(before.len()).map_err(|_| DagRunWorkspaceError::ScopedSourceBounds)?;
        let mut content = Vec::with_capacity(capacity);
        file.by_ref()
            .take(crate::dag_git_store::MAX_HASHED_FILE_BYTES + 1)
            .read_to_end(&mut content)
            .map_err(|source| DagRunWorkspaceError::Io {
                context: "reading scoped source file",
                source,
            })?;
        if u64::try_from(content.len()).map_err(|_| DagRunWorkspaceError::ScopedSourceBounds)?
            != before.len()
            || has_secret_marker(&content)
        {
            return Err(DagRunWorkspaceError::InvalidScopedSource {
                reason: "source file changed during capture or contains a credential marker",
            });
        }
        let after =
            fs::symlink_metadata(source_path).map_err(|source| DagRunWorkspaceError::Io {
                context: "revalidating scoped source file",
                source,
            })?;
        if after.file_type().is_symlink()
            || !same_file(before, &after)
            || before.modified().ok() != after.modified().ok()
            || source_mode(before) != source_mode(&after)
            || fs::canonicalize(source_path).ok().as_deref() != Some(source_path)
        {
            return Err(DagRunWorkspaceError::ScopedSourceChanged);
        }
        Ok(content)
    }

    fn materialize_source_file(
        &self,
        workspace_relative: &WorkspaceRelativePath,
        mode: u32,
        content: &[u8],
    ) -> Result<(), DagRunWorkspaceError> {
        let Some(stage_root) = self.stage_root else {
            return Ok(());
        };
        let destination = stage_root.join(workspace_relative.as_path());
        let parent = destination
            .parent()
            .ok_or(DagRunWorkspaceError::InvalidScopedSource {
                reason: "input file has no destination parent",
            })?;
        fs::create_dir_all(parent).map_err(|source| DagRunWorkspaceError::Io {
            context: "creating scoped source destination directory",
            source,
        })?;
        fs::write(&destination, content).map_err(|source| DagRunWorkspaceError::Io {
            context: "materializing scoped source file",
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&destination, fs::Permissions::from_mode(mode)).map_err(
                |source| DagRunWorkspaceError::Io {
                    context: "restoring scoped source executable mode",
                    source,
                },
            )?;
        }
        Ok(())
    }
}

fn verify_not_ignored(
    repo_root: &Path,
    workspace_repo_root: &Path,
    paths: &[WorkspaceRelativePath],
) -> Result<(), DagRunWorkspaceError> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut input = Vec::new();
    for path in paths {
        let relative = path
            .as_path()
            .strip_prefix(workspace_repo_root)
            .map_err(|_| DagRunWorkspaceError::InvalidScopedSource {
                reason: "untracked input path is outside its repository root",
            })?;
        let value = relative
            .to_str()
            .ok_or(DagRunWorkspaceError::InvalidScopedSource {
                reason: "Git source paths must be UTF-8",
            })?;
        input.extend_from_slice(value.as_bytes());
        input.push(0);
    }
    let output = git_bytes(
        repo_root,
        &["check-ignore", "--no-index", "-z", "--stdin"],
        Some(&input),
        MAX_GIT_LIST_BYTES,
        true,
    )?;
    if output.status.success() {
        return Err(DagRunWorkspaceError::InvalidScopedSource {
            reason: "ignored untracked inputs are not eligible for snapshot",
        });
    }
    if output.status.code() != Some(1) {
        return Err(DagRunWorkspaceError::GitCommandFailed {
            context: "checking untracked scoped source paths",
            detail: "Git failed to evaluate untracked path exclusions".to_owned(),
        });
    }
    Ok(())
}

fn git_text(repo: &Path, args: &[&str]) -> Result<String, DagRunWorkspaceError> {
    let output = git_bytes(repo, args, None, 4096, false)?;
    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_owned())
        .map_err(|_| DagRunWorkspaceError::InvalidScopedSource {
            reason: "Git returned a non-UTF-8 identity",
        })
}

fn git_bytes(
    repo: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    output_limit: usize,
    allow_exit_1: bool,
) -> Result<crate::git_safety::GitOutput, DagRunWorkspaceError> {
    let arguments = args.iter().map(OsString::from).collect::<Vec<_>>();
    let spec = GitProcessSpec {
        operation: "inspect scoped repository input",
        current_dir: repo,
        arguments: &arguments,
        stdin,
        extra_env: &[],
        output_limit,
        cancellation: None,
    };
    let output = run_bounded_git_process(&spec, || Ok(()), || Ok(())).map_err(|error| {
        DagRunWorkspaceError::GitCommandFailed {
            context: "inspecting scoped repository input",
            detail: error.to_string(),
        }
    })?;
    if !(output.status.success() || allow_exit_1 && output.status.code() == Some(1)) {
        return Err(DagRunWorkspaceError::GitCommandFailed {
            context: "inspecting scoped repository input",
            detail: format!("Git exited with status {:?}", output.status.code()),
        });
    }
    Ok(output)
}

fn parse_commit_id(raw: &str) -> Result<GitCommitId, DagRunWorkspaceError> {
    if raw.len() != 40 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(DagRunWorkspaceError::InvalidScopedSource {
            reason: "repository HEAD must be a full SHA-1 commit ID",
        });
    }
    let mut bytes = [0_u8; 20];
    for (index, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_nibble(pair[0]).ok_or(DagRunWorkspaceError::InvalidScopedSource {
            reason: "repository HEAD is malformed",
        })?;
        let low = hex_nibble(pair[1]).ok_or(DagRunWorkspaceError::InvalidScopedSource {
            reason: "repository HEAD is malformed",
        })?;
        bytes[index] = high << 4 | low;
    }
    Ok(GitCommitId::from_sha1_bytes(bytes))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn anchor_file_state(
    anchor: &mut blake3::Hasher,
    path: &WorkspaceRelativePath,
    state: u8,
    mode: u32,
    content: &[u8],
) {
    anchor.update(path.as_path().to_str().unwrap_or_default().as_bytes());
    anchor.update(&[0, state]);
    anchor.update(&mode.to_be_bytes());
    anchor.update(
        &u64::try_from(content.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    anchor.update(blake3::hash(content).as_bytes());
    anchor.update(b"\n");
}

fn anchor_excluded_file_state(anchor: &mut blake3::Hasher, path: &WorkspaceRelativePath) {
    anchor.update(path.as_path().to_str().unwrap_or_default().as_bytes());
    anchor.update(&[0, 2]);
    anchor.update(b"candidate-settlement-path\n");
}

fn add_source_path_bytes(
    bounds: &mut SourceBounds,
    byte_count: usize,
) -> Result<(), DagRunWorkspaceError> {
    bounds.path_bytes = bounds
        .path_bytes
        .checked_add(byte_count)
        .ok_or(DagRunWorkspaceError::ScopedSourceBounds)?;
    if bounds.path_bytes > forge_domain::MAX_DAG_RUN_SCOPED_PATH_BYTES {
        return Err(DagRunWorkspaceError::ScopedSourceBounds);
    }
    Ok(())
}

fn source_mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        }
    }
    #[cfg(not(unix))]
    {
        0o644
    }
}

fn same_file(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        before.dev() == after.dev() && before.ino() == after.ino() && before.len() == after.len()
    }
    #[cfg(not(unix))]
    {
        before.len() == after.len()
    }
}

fn directory_device(path: &Path) -> Result<u64, DagRunWorkspaceError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(path)
            .map(|metadata| metadata.dev())
            .map_err(|source| DagRunWorkspaceError::Io {
                context: "observing scoped source device",
                source,
            })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(0)
    }
}

pub(super) fn is_denied_path(path: &Path) -> bool {
    let components = path
        .components()
        .filter_map(|component| component.as_os_str().to_str())
        .collect::<Vec<_>>();
    if components.iter().any(|component| {
        matches!(
            component.to_ascii_lowercase().as_str(),
            ".git"
                | ".codex"
                | ".forge"
                | ".heterarchy-forge"
                | ".aws"
                | ".ssh"
                | ".cache"
                | ".cargo"
                | ".venv"
                | "venv"
                | "target"
                | "node_modules"
                | "__pycache__"
                | ".pytest_cache"
                | ".mypy_cache"
                | ".ruff_cache"
                | ".tox"
                | ".next"
                | ".gradle"
                | ".bundle"
                | "pods"
                | "build"
                | "dist"
                | "coverage"
                | "secrets"
                | "credentials"
        )
    }) {
        return true;
    }
    let Some(file_name) = components.last() else {
        return true;
    };
    let lower = file_name.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || matches!(
            lower.as_str(),
            ".netrc" | ".npmrc" | ".pypirc" | "id_rsa" | "id_ed25519" | "known_hosts"
        )
        || [
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            ".keystore",
            ".sqlite",
            ".sqlite3",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn has_secret_marker(content: &[u8]) -> bool {
    [
        b"-----BEGIN PRIVATE KEY-----".as_slice(),
        b"-----BEGIN RSA PRIVATE KEY-----".as_slice(),
        b"-----BEGIN OPENSSH PRIVATE KEY-----".as_slice(),
        b"AKIA".as_slice(),
        b"ghp_".as_slice(),
        b"github_pat_".as_slice(),
        b"xoxb-".as_slice(),
        b"sk_live_".as_slice(),
    ]
    .iter()
    .any(|marker| {
        content
            .windows(marker.len())
            .any(|window| window == *marker)
    })
}

#[derive(Debug, Default)]
struct SourceBounds {
    source_path_count: usize,
    path_bytes: usize,
    file_count: usize,
    total_bytes: u64,
}

struct ScopedStageGuard(PathBuf);

impl Drop for ScopedStageGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn encode_source_manifest(dag_run_id: DagRunId, source: &ScopedSourceManifest) -> Vec<u8> {
    let mut out = String::new();
    let _ = writeln!(out, "version={SOURCE_MANIFEST_VERSION}");
    let _ = writeln!(out, "dag_run_id={dag_run_id}");
    let _ = writeln!(out, "source_digest={}", encode_hex(&source.scope.digest()));
    let _ = writeln!(out, "tree_blake3={}", source.tree_blake3);
    let _ = writeln!(
        out,
        "repository_count={}",
        source.scope.repositories().len()
    );
    let _ = writeln!(out, "---");
    for (repository, anchor) in source
        .scope
        .repositories()
        .iter()
        .zip(&source.repository_anchors)
    {
        let root = repository.root().as_path().to_str().unwrap_or_default();
        let head = encode_hex(repository.expected_head().object_id().as_bytes());
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}",
            encode_hex(root.as_bytes()),
            head,
            encode_hex(anchor),
            repository.untracked_paths().len()
        );
        for path in repository.untracked_paths() {
            let value = path.as_path().to_str().unwrap_or_default();
            let _ = writeln!(out, "{}", encode_hex(value.as_bytes()));
        }
    }
    out.into_bytes()
}

fn parse_source_manifest(
    path: &Path,
    text: &str,
    dag_run_id: DagRunId,
    tree_blake3: &str,
) -> Result<ScopedSourceManifest, DagRunWorkspaceError> {
    let mut lines = text.lines();
    let version = required_source_header(path, lines.next(), "version")?;
    let id = required_source_header(path, lines.next(), "dag_run_id")?;
    let digest = required_source_header(path, lines.next(), "source_digest")?;
    let tree = required_source_header(path, lines.next(), "tree_blake3")?;
    let count = required_source_header(path, lines.next(), "repository_count")?;
    let separator = lines
        .next()
        .ok_or_else(|| source_corrupt(path, "missing source records"))?;
    if version != SOURCE_MANIFEST_VERSION
        || id != dag_run_id.to_string()
        || tree != tree_blake3
        || separator != "---"
    {
        return Err(source_corrupt(path, "scoped source identity mismatch"));
    }
    let repository_count = count
        .parse::<usize>()
        .map_err(|_| source_corrupt(path, "invalid repository count"))?;
    if repository_count == 0 || repository_count > forge_domain::MAX_DAG_RUN_SCOPED_REPOSITORIES {
        return Err(source_corrupt(path, "repository count exceeds bound"));
    }
    let mut repositories = Vec::with_capacity(repository_count);
    let mut anchors = Vec::with_capacity(repository_count);
    let mut total_untracked = 0_usize;
    for _ in 0..repository_count {
        let line = lines
            .next()
            .ok_or_else(|| source_corrupt(path, "missing repository record"))?;
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 4 {
            return Err(source_corrupt(path, "invalid repository record"));
        }
        let root = decode_hex_string(fields[0], path)?;
        let root = WorkspaceRelativePath::new(PathBuf::from(root))
            .map_err(|_| source_corrupt(path, "invalid repository root"))?;
        let head_bytes = decode_hex_array::<20>(fields[1], path)?;
        let head = GitCommitId::from_sha1_bytes(head_bytes);
        let anchor = decode_hex_array::<32>(fields[2], path)?;
        let untracked_count = fields[3]
            .parse::<usize>()
            .map_err(|_| source_corrupt(path, "invalid untracked path count"))?;
        total_untracked = total_untracked
            .checked_add(untracked_count)
            .ok_or_else(|| source_corrupt(path, "untracked path count overflow"))?;
        if total_untracked > forge_domain::MAX_DAG_RUN_SCOPED_UNTRACKED_PATHS {
            return Err(source_corrupt(path, "untracked path count exceeds bound"));
        }
        let mut untracked_paths = Vec::with_capacity(untracked_count);
        for _ in 0..untracked_count {
            let raw = lines
                .next()
                .ok_or_else(|| source_corrupt(path, "missing untracked path"))?;
            let decoded = decode_hex_string(raw, path)?;
            let path = WorkspaceRelativePath::new(PathBuf::from(decoded))
                .map_err(|_| source_corrupt(path, "invalid untracked path"))?;
            untracked_paths.push(path);
        }
        repositories.push(
            DagRunScopedRepository::new(root, head, untracked_paths)
                .map_err(|_| source_corrupt(path, "invalid repository scope"))?,
        );
        anchors.push(anchor);
    }
    if lines.next().is_some() {
        return Err(source_corrupt(path, "trailing scoped source records"));
    }
    let scope = DagRunScopedSource::new(repositories)
        .map_err(|_| source_corrupt(path, "invalid scoped source"))?;
    if encode_hex(&scope.digest()) != digest {
        return Err(source_corrupt(path, "scoped source digest mismatch"));
    }
    Ok(ScopedSourceManifest {
        scope,
        repository_anchors: anchors,
        tree_blake3: tree.to_owned(),
    })
}

fn required_source_header<'a>(
    path: &Path,
    line: Option<&'a str>,
    expected_key: &str,
) -> Result<&'a str, DagRunWorkspaceError> {
    let Some(line) = line else {
        return Err(source_corrupt(path, "missing source header"));
    };
    let Some((key, value)) = line.split_once('=') else {
        return Err(source_corrupt(path, "invalid source header"));
    };
    if key != expected_key {
        return Err(source_corrupt(path, "unexpected source header"));
    }
    Ok(value)
}

fn decode_hex_string(value: &str, path: &Path) -> Result<String, DagRunWorkspaceError> {
    let bytes = decode_hex_vec(value, path)?;
    String::from_utf8(bytes).map_err(|_| source_corrupt(path, "source path is not UTF-8"))
}

fn decode_hex_array<const N: usize>(
    value: &str,
    path: &Path,
) -> Result<[u8; N], DagRunWorkspaceError> {
    let bytes = decode_hex_vec(value, path)?;
    bytes
        .try_into()
        .map_err(|_| source_corrupt(path, "source digest length is invalid"))
}

fn decode_hex_vec(value: &str, path: &Path) -> Result<Vec<u8>, DagRunWorkspaceError> {
    if !value.len().is_multiple_of(2) {
        return Err(source_corrupt(path, "invalid source hex length"));
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high =
                hex_nibble(pair[0]).ok_or_else(|| source_corrupt(path, "invalid source hex"))?;
            let low =
                hex_nibble(pair[1]).ok_or_else(|| source_corrupt(path, "invalid source hex"))?;
            Ok(high << 4 | low)
        })
        .collect()
}

fn source_corrupt(path: &Path, reason: &'static str) -> DagRunWorkspaceError {
    DagRunWorkspaceError::CorruptManifest {
        path: path.to_path_buf(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::process::Command;

    use forge_domain::{DagRunMemberId, DagRunWorkspaceMode, TimestampMillis, WorkspaceId};
    use uuid::Uuid;

    use super::*;
    use crate::{
        WorkspaceStateLayout,
        dag_run_workspace::{
            capture_dag_run_member_output, inspect_dag_run_member_workspace,
            provision_dag_run_member_workspace_scoped_in,
        },
    };

    type TestResult<T> = Result<T, Box<dyn Error>>;

    struct TestTree(PathBuf);

    impl Drop for TestTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_tree(label: &str) -> TestResult<TestTree> {
        let configured = std::env::var_os("HETERARCHY_TEST_WORKTREE_ROOT")
            .ok_or("SSD test worktree root was not configured")?;
        let root = PathBuf::from(configured).join(format!(
            "forge-scoped-source-{}-{}-{label}",
            std::process::id(),
            Uuid::now_v7()
        ));
        fs::create_dir_all(&root)?;
        Ok(TestTree(root))
    }

    fn git(root: &Path, args: &[&str]) -> TestResult<String> {
        let output = Command::new(crate::FORGE_GIT_PROGRAM)
            .current_dir(root)
            .args(args)
            .env_clear()
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()?;
        if !output.status.success() {
            return Err(format!("Git test fixture command failed with {:?}", output.status).into());
        }
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    fn initialize_repo(
        workspace: &Path,
        name: &str,
        seed: &str,
    ) -> TestResult<(PathBuf, GitCommitId)> {
        let root = workspace.join(name);
        fs::create_dir_all(root.join("src"))?;
        git(&root, &["init", "--quiet"])?;
        git(&root, &["config", "user.name", "Forge Scoped Input Test"])?;
        git(
            &root,
            &["config", "user.email", "scoped-input@example.invalid"],
        )?;
        fs::write(root.join("src/lib.rs"), seed.as_bytes())?;
        fs::write(root.join(".env"), b"SECRET=not-copied\n")?;
        fs::create_dir_all(root.join("target/debug"))?;
        fs::write(root.join("target/debug/cache.bin"), b"cache-not-copied\n")?;
        fs::create_dir_all(root.join(".codex/state"))?;
        fs::write(root.join(".codex/state/agent.json"), b"state-not-copied\n")?;
        git(&root, &["add", "-f", "."])?;
        git(&root, &["commit", "--quiet", "-m", "initial"])?;
        let head = parse_commit_id(&git(&root, &["rev-parse", "--verify", "HEAD^{commit}"])?)?;
        Ok((root, head))
    }

    fn scope(first_head: GitCommitId, second_head: GitCommitId) -> TestResult<DagRunScopedSource> {
        Ok(DagRunScopedSource::new(vec![
            DagRunScopedRepository::new(
                WorkspaceRelativePath::new("repo-a".into())?,
                first_head,
                Vec::new(),
            )?,
            DagRunScopedRepository::new(
                WorkspaceRelativePath::new("repo-b".into())?,
                second_head,
                vec![WorkspaceRelativePath::new("repo-b/new.rs".into())?],
            )?,
        ])?)
    }

    fn source_status(repo: &Path) -> TestResult<Vec<u8>> {
        let output = Command::new(crate::FORGE_GIT_PROGRAM)
            .current_dir(repo)
            .args([
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
                "--ignored=matching",
            ])
            .env_clear()
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()?;
        if !output.status.success() {
            return Err("could not inspect scoped source test status".into());
        }
        Ok(output.stdout)
    }

    #[test]
    fn scoped_inherit_snapshots_dirty_multi_repo_and_selected_untracked_without_source_writes()
    -> TestResult<()> {
        let tree = test_tree("inherit")?;
        let workspace = tree.0.join("workspace");
        fs::create_dir_all(&workspace)?;
        let (repo_a, head_a) = initialize_repo(&workspace, "repo-a", "before-a\n")?;
        let (repo_b, head_b) = initialize_repo(&workspace, "repo-b", "before-b\n")?;
        fs::write(repo_a.join("src/lib.rs"), b"dirty-a\n")?;
        fs::write(repo_b.join("src/lib.rs"), b"dirty-last-repository\n")?;
        fs::write(repo_b.join("new.rs"), b"explicit-untracked\n")?;
        let before_a = source_status(&repo_a)?;
        let before_b = source_status(&repo_b)?;
        let initial_first_repo_contents = fs::read(repo_a.join("src/lib.rs"))?;
        let initial_second_repo_contents = fs::read(repo_b.join("src/lib.rs"))?;
        let before_untracked = fs::read(repo_b.join("new.rs"))?;

        let _initialized = WorkspaceStateLayout::initialize(&workspace)?;
        let layout = WorkspaceStateLayout::inspect_existing(&workspace)?
            .ok_or("Workspace state layout was not initialized")?;
        let source = scope(head_a, head_b)?;
        let run_id = DagRunId::from_uuid(Uuid::from_u128(0xA101));
        let member_id = DagRunMemberId::from_uuid(Uuid::from_u128(0xA102));
        let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(0xA103));
        let worktrees = tree.0.join("worktrees");
        fs::create_dir_all(&worktrees)?;
        let receipt = provision_dag_run_member_workspace_scoped_in(
            &layout,
            Some(&worktrees),
            Some(workspace_id),
            run_id,
            member_id,
            DagRunWorkspaceMode::Inherit,
            None,
            TimestampMillis::new(10)?,
            Some(&source),
        )?;

        assert_eq!(receipt.source_scope_digest(), Some(source.digest()));
        assert_eq!(
            fs::read(receipt.worktree_path().join("repo-a/src/lib.rs"))?,
            b"dirty-a\n"
        );
        assert_eq!(
            fs::read(receipt.worktree_path().join("repo-b/src/lib.rs"))?,
            b"dirty-last-repository\n"
        );
        assert_eq!(
            fs::read(receipt.worktree_path().join("repo-b/new.rs"))?,
            b"explicit-untracked\n"
        );
        assert!(!receipt.worktree_path().join("repo-a/.env").exists());
        assert!(!receipt.worktree_path().join("repo-a/target").exists());
        assert!(!receipt.worktree_path().join("repo-a/.codex").exists());

        let modified_worker_path = receipt.worktree_path().join("repo-b/src/lib.rs");
        fs::write(&modified_worker_path, b"worker-attempt\n")?;
        let error =
            capture_dag_run_member_output(&layout, run_id, member_id, TimestampMillis::new(11)?)
                .err()
                .ok_or("mutated Inherit worktree must be rejected")?;
        assert!(matches!(
            error,
            DagRunWorkspaceError::InheritWorkspaceMutated { .. }
        ));
        assert_eq!(source_status(&repo_a)?, before_a);
        assert_eq!(source_status(&repo_b)?, before_b);
        assert_eq!(
            fs::read(repo_a.join("src/lib.rs"))?,
            initial_first_repo_contents
        );
        assert_eq!(
            fs::read(repo_b.join("src/lib.rs"))?,
            initial_second_repo_contents
        );
        assert_eq!(fs::read(repo_b.join("new.rs"))?, before_untracked);
        verify_source_unchanged(
            &layout,
            &read_source_manifest(&layout, run_id, receipt.initial_tree_blake3())?
                .ok_or("scoped source manifest was not persisted")?,
        )?;
        let reopened = inspect_dag_run_member_workspace(&layout, run_id, member_id)?
            .ok_or("isolated worktree was not recoverable")?;
        assert!(reopened.worktree_path().join("repo-b/src/lib.rs").is_file());
        Ok(())
    }

    #[test]
    fn scoped_untracked_secrets_and_wrong_heads_fail_without_touching_source() -> TestResult<()> {
        let tree = test_tree("rejections")?;
        let workspace = tree.0.join("workspace");
        fs::create_dir_all(&workspace)?;
        let (repo, head) = initialize_repo(&workspace, "repo", "clean\n")?;
        fs::write(repo.join(".env.local"), b"SERVICE_TOKEN=not-for-copy\n")?;
        let before_status = source_status(&repo)?;
        let _initialized = WorkspaceStateLayout::initialize(&workspace)?;
        let layout = WorkspaceStateLayout::inspect_existing(&workspace)?
            .ok_or("Workspace state layout was not initialized")?;
        let base = DagRunScopedRepository::new(
            WorkspaceRelativePath::new("repo".into())?,
            head,
            vec![WorkspaceRelativePath::new("repo/.env.local".into())?],
        )?;
        let scope = DagRunScopedSource::new(vec![base])?;
        let result = prepare_scoped_baseline(
            &layout,
            DagRunId::from_uuid(Uuid::from_u128(0xA201)),
            TimestampMillis::new(20)?,
            &scope,
        );
        assert!(matches!(
            result,
            Err(DagRunWorkspaceError::InvalidScopedSource { .. })
        ));
        assert_eq!(source_status(&repo)?, before_status);
        assert_eq!(
            fs::read(repo.join(".env.local"))?,
            b"SERVICE_TOKEN=not-for-copy\n"
        );

        let wrong_head = GitCommitId::from_sha1_bytes([0xAB; 20]);
        let wrong_scope = DagRunScopedSource::new(vec![DagRunScopedRepository::new(
            WorkspaceRelativePath::new("repo".into())?,
            wrong_head,
            Vec::new(),
        )?])?;
        assert!(matches!(
            prepare_scoped_baseline(
                &layout,
                DagRunId::from_uuid(Uuid::from_u128(0xA202)),
                TimestampMillis::new(21)?,
                &wrong_scope,
            ),
            Err(DagRunWorkspaceError::InvalidScopedSource { .. })
        ));
        assert_eq!(source_status(&repo)?, before_status);
        Ok(())
    }

    #[test]
    fn scoped_share_mode_is_denied_before_git_store_or_worktree_creation() -> TestResult<()> {
        let tree = test_tree("write-denied")?;
        let workspace = tree.0.join("workspace");
        fs::create_dir_all(&workspace)?;
        let (repo, head) = initialize_repo(&workspace, "repo", "clean\n")?;
        let before_status = source_status(&repo)?;
        let _initialized = WorkspaceStateLayout::initialize(&workspace)?;
        let layout = WorkspaceStateLayout::inspect_existing(&workspace)?
            .ok_or("Workspace state layout was not initialized")?;
        let worktrees = tree.0.join("worktrees");
        fs::create_dir_all(&worktrees)?;
        let source = DagRunScopedSource::new(vec![DagRunScopedRepository::new(
            WorkspaceRelativePath::new("repo".into())?,
            head,
            Vec::new(),
        )?])?;
        let run_id = DagRunId::from_uuid(Uuid::from_u128(0xA301));
        let result = provision_dag_run_member_workspace_scoped_in(
            &layout,
            Some(&worktrees),
            Some(WorkspaceId::from_uuid(Uuid::from_u128(0xA302))),
            run_id,
            DagRunMemberId::from_uuid(Uuid::from_u128(0xA303)),
            DagRunWorkspaceMode::Share,
            None,
            TimestampMillis::new(30)?,
            Some(&source),
        );
        assert!(matches!(
            result,
            Err(DagRunWorkspaceError::ScopedWriteModeDenied)
        ));
        assert!(!source_manifest_path(&layout, run_id).exists());
        assert!(!crate::dag_git_store::dag_git_store_dir(&layout).exists());
        assert_eq!(source_status(&repo)?, before_status);
        Ok(())
    }
}
