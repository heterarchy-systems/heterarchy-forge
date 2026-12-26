//! External DAG run worktree path confinement and `<workspace_root>` non-nesting validation.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use forge_domain::{DagRunId, DagRunMemberId, WorkspaceId};

use super::DagRunWorkspaceError;
use crate::ExistingWorkspaceStateLayout;
use crate::dag_git_store::{WORKTREE_DIR_NAME, resolve_workspace_scope_segment};

pub(super) fn resolve_dag_run_scope_dir(
    layout: &ExistingWorkspaceStateLayout,
    external_worktrees_root: &Path,
    workspace_id: WorkspaceId,
) -> Result<PathBuf, DagRunWorkspaceError> {
    validate_external_worktree_root(external_worktrees_root, layout.workspace_root())?;
    let scope_segment = resolve_workspace_scope_segment(workspace_id);
    let scope_dir = external_worktrees_root.join(scope_segment);
    validate_external_worktree_path(&scope_dir, layout.workspace_root())?;
    Ok(scope_dir)
}

pub(super) fn resolve_dag_run_external_worktree_path(
    layout: &ExistingWorkspaceStateLayout,
    external_worktrees_root: &Path,
    workspace_id: WorkspaceId,
    dag_run_id: DagRunId,
    member_id: DagRunMemberId,
) -> Result<PathBuf, DagRunWorkspaceError> {
    let scope_dir = resolve_dag_run_scope_dir(layout, external_worktrees_root, workspace_id)?;
    let worktree_path = scope_dir
        .join(dag_run_id.to_string())
        .join(member_id.to_string())
        .join(WORKTREE_DIR_NAME);
    validate_external_worktree_path(&worktree_path, layout.workspace_root())?;
    Ok(worktree_path)
}

pub(super) fn validate_external_worktree_root(
    root: &Path,
    workspace_root: &Path,
) -> Result<(), DagRunWorkspaceError> {
    reject_malformed_external_path(root)?;
    let canonical_root = resolve_path_with_existing_prefix(root)?;
    let canonical_ws = resolve_path_with_existing_prefix(workspace_root)?;
    if is_same_or_child(root, workspace_root) || is_same_or_child(&canonical_root, &canonical_ws) {
        return Err(DagRunWorkspaceError::WorktreeInsideWorkspaceRoot {
            path: root.to_path_buf(),
            workspace_root: workspace_root.to_path_buf(),
        });
    }
    Ok(())
}

pub(super) fn validate_external_worktree_path(
    path: &Path,
    workspace_root: &Path,
) -> Result<(), DagRunWorkspaceError> {
    reject_malformed_external_path(path)?;
    let canonical_path = resolve_path_with_existing_prefix(path)?;
    let canonical_ws = resolve_path_with_existing_prefix(workspace_root)?;
    if is_same_or_child(path, workspace_root)
        || is_same_or_child(&canonical_path, &canonical_ws)
        || is_same_or_child(workspace_root, path)
        || is_same_or_child(&canonical_ws, &canonical_path)
        || is_physically_inside(&canonical_path, &canonical_ws)?
    {
        return Err(DagRunWorkspaceError::WorktreeInsideWorkspaceRoot {
            path: path.to_path_buf(),
            workspace_root: workspace_root.to_path_buf(),
        });
    }
    Ok(())
}

/// `..` is refused because the OS resolves a preceding symlink first, so collapsing it
/// textually can hide a path inside the workspace.
fn reject_malformed_external_path(path: &Path) -> Result<(), DagRunWorkspaceError> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(DagRunWorkspaceError::InvalidExternalWorktreeRoot {
            path: path.to_path_buf(),
            reason: "external worktree path must be absolute without `..` components",
        });
    }
    Ok(())
}

/// Whether the deepest existing ancestor of `path` lies physically inside `workspace_root`.
/// Follows real parents by identity: `canonicalize` leaves some spellings distinct, such as
/// macOS firmlinks and `/.vol`, and their textual ancestors need not include the workspace.
fn is_physically_inside(path: &Path, workspace_root: &Path) -> Result<bool, DagRunWorkspaceError> {
    let io_error = |source| DagRunWorkspaceError::Io {
        context: "inspecting DAG run external worktree path identity",
        source,
    };
    let identity = |path: &Path| fs::metadata(path).map(|found| (found.dev(), found.ino()));
    let workspace = identity(workspace_root).map_err(io_error)?;

    let mut cursor = path.to_path_buf();
    let mut current = loop {
        match identity(&cursor) {
            Ok(found) => break found,
            Err(error) if error.kind() == io::ErrorKind::NotFound && cursor.pop() => {}
            Err(source) => return Err(io_error(source)),
        }
    };
    // Terminates: each step lengthens the path, so the OS path-length limit refuses any cycle.
    loop {
        if current == workspace {
            return Ok(true);
        }
        cursor.push("..");
        let parent = identity(&cursor).map_err(io_error)?;
        if parent == current {
            return Ok(false);
        }
        current = parent;
    }
}

fn is_same_or_child(candidate: &Path, parent: &Path) -> bool {
    let norm_candidate = normalize_lexical_absolute(candidate);
    let norm_parent = normalize_lexical_absolute(parent);
    match (norm_candidate, norm_parent) {
        (Some(c), Some(p)) => c == p || c.starts_with(&p),
        _ => candidate == parent || candidate.starts_with(parent),
    }
}

fn normalize_lexical_absolute(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut stack = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                let _ = stack.pop();
            }
            Component::Normal(segment) => stack.push(segment),
            Component::Prefix(_) => return None,
        }
    }
    let mut out = PathBuf::from("/");
    for segment in stack {
        out.push(segment);
    }
    Some(out)
}

fn resolve_path_with_existing_prefix(path: &Path) -> Result<PathBuf, DagRunWorkspaceError> {
    let normalized = normalize_lexical_absolute(path).unwrap_or_else(|| path.to_path_buf());
    let mut suffix = Vec::new();
    let mut cursor = normalized.as_path();
    loop {
        match fs::canonicalize(cursor) {
            Ok(mut canonical) => {
                for segment in suffix.into_iter().rev() {
                    canonical.push(segment);
                }
                return Ok(canonical);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let Some(name) = cursor.file_name() else {
                    return Ok(normalized);
                };
                suffix.push(name.to_os_string());
                let Some(parent) = cursor.parent() else {
                    return Ok(normalized);
                };
                cursor = parent;
            }
            Err(source) => {
                return Err(DagRunWorkspaceError::Io {
                    context: "canonicalizing DAG run external worktree path",
                    source,
                });
            }
        }
    }
}
