use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_domain::{TimestampMillis, WorkspaceId};
use uuid::Uuid;

use super::manifests::dag_run_metadata_dir;
use super::sha256::Sha256State;
use super::*;
use crate::dag_git_store::{encode_hex, run_git_in_workdir};
use crate::{ExistingWorkspaceStateLayout, WorkspaceStateLayout};

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

struct DagRunWorkspaceTestHarness {
    root: PathBuf,
    worktrees_root: PathBuf,
    workspace_root: PathBuf,
    layout: ExistingWorkspaceStateLayout,
    workspace_id: WorkspaceId,
    dag_run_id: DagRunId,
}

impl DagRunWorkspaceTestHarness {
    fn new(
        label: &str,
        initial_files: &[(&str, &str)],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "heterarchy-forge-dag-run-ws-{label}-{}-{id}",
            std::process::id()
        ));
        let worktrees_root = root.join("worktrees");
        let workspace_root = root.join("location").join("workspace-0");
        fs::create_dir_all(&workspace_root)?;
        fs::create_dir_all(&worktrees_root)?;
        for (rel_path, content) in initial_files {
            let target = workspace_root.join(rel_path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(target, content)?;
        }
        let _ = WorkspaceStateLayout::initialize(&workspace_root)?;
        let layout = WorkspaceStateLayout::inspect_existing(&workspace_root)?
            .ok_or("missing workspace state layout")?;
        Ok(Self {
            root,
            worktrees_root,
            workspace_root,
            layout,
            workspace_id: WorkspaceId::from_uuid(Uuid::from_u128(0xCC00 + u128::from(id))),
            dag_run_id: DagRunId::from_uuid(Uuid::from_u128(0xDD00 + u128::from(id))),
        })
    }

    fn provision(
        &self,
        member_id: DagRunMemberId,
        mode: DagRunWorkspaceMode,
        candidate_commit_oid: Option<&str>,
        at_ms: i64,
    ) -> Result<DagRunWorkspaceReceipt, DagRunWorkspaceError> {
        provision_dag_run_member_workspace_scoped_in(
            &self.layout,
            &self.worktrees_root,
            self.workspace_id,
            self.dag_run_id,
            member_id,
            mode,
            candidate_commit_oid,
            TimestampMillis::new(at_ms).map_err(|_| DagRunWorkspaceError::CorruptManifest {
                path: self.workspace_root.clone(),
                reason: "invalid test timestamp",
            })?,
            None,
        )
    }
}

impl Drop for DagRunWorkspaceTestHarness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn member(seed: u128) -> DagRunMemberId {
    DagRunMemberId::from_uuid(Uuid::from_u128(seed))
}

#[test]
fn sha256_matches_nist_test_vectors() {
    let empty = Sha256State::new().finalize();
    assert_eq!(
        encode_hex(&empty),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let mut abc_hasher = Sha256State::new();
    abc_hasher.update(b"abc");
    assert_eq!(
        encode_hex(&abc_hasher.finalize()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let mut multi_hasher = Sha256State::new();
    multi_hasher.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    assert_eq!(
        encode_hex(&multi_hasher.finalize()),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn external_worktree_root_inside_workspace_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let harness = DagRunWorkspaceTestHarness::new("paths", &[("sub/lib.rs", "fn main() {}\n")])?;
    let workspace_alias = harness.root.join("workspace-alias");
    symlink(&harness.workspace_root, &workspace_alias)?;
    let mut bases = vec![harness.workspace_root.clone(), workspace_alias];
    // macOS spellings inside the workspace that `canonicalize` may not normalize.
    let workspace = harness.layout.workspace_root();
    let identity = fs::metadata(workspace)?;
    let subdirectory = fs::metadata(workspace.join("sub"))?;
    for spelling in [
        Path::new("/System/Volumes/Data").join(workspace.strip_prefix("/")?),
        PathBuf::from(format!("/.vol/{}/{}", identity.dev(), identity.ino())),
        PathBuf::from(format!(
            "/.vol/{}/{}",
            subdirectory.dev(),
            subdirectory.ino()
        )),
    ] {
        if spelling.is_dir()
            && !fs::canonicalize(&spelling).is_ok_and(|path| path.starts_with(workspace))
        {
            bases.push(spelling);
        } else {
            eprintln!("SKIPPED row, no distinct spelling: {}", spelling.display());
        }
    }
    for base in &bases {
        let nested = provision_dag_run_member_workspace_scoped_in(
            &harness.layout,
            &base.join("nested-worktrees"),
            harness.workspace_id,
            harness.dag_run_id,
            member(1),
            DagRunWorkspaceMode::Share,
            None,
            TimestampMillis::new(1_000)?,
            None,
        );
        assert!(
            matches!(
                nested,
                Err(DagRunWorkspaceError::WorktreeInsideWorkspaceRoot { .. })
            ),
            "{}: {nested:?}",
            base.display()
        );
    }
    Ok(())
}

#[test]
fn malformed_external_worktree_root_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let harness = DagRunWorkspaceTestHarness::new("malformed", &[("sub/lib.rs", "\n")])?;
    let alias = harness.root.join("alias");
    symlink(harness.workspace_root.join("sub"), &alias)?;
    // The OS resolves `alias/..` to the workspace root; a textual `..` collapse does not.
    for root in [PathBuf::from("relative/worktrees"), alias.join("..")] {
        let result = provision_dag_run_member_workspace_scoped_in(
            &harness.layout,
            &root,
            harness.workspace_id,
            harness.dag_run_id,
            member(1),
            DagRunWorkspaceMode::Share,
            None,
            TimestampMillis::new(1_000)?,
            None,
        );
        assert!(
            matches!(
                result,
                Err(DagRunWorkspaceError::InvalidExternalWorktreeRoot { .. })
            ),
            "{}: {result:?}",
            root.display()
        );
    }
    Ok(())
}

#[test]
fn inherit_mode_enforces_immutability_and_forbids_convergence_candidate()
-> Result<(), Box<dyn std::error::Error>> {
    let harness = DagRunWorkspaceTestHarness::new(
        "inherit",
        &[("src/lib.rs", "pub fn val() -> u32 { 1 }\n")],
    )?;
    let verifier = member(10);
    let receipt = harness.provision(verifier, DagRunWorkspaceMode::Inherit, None, 1_000)?;
    assert_eq!(receipt.mode(), DagRunWorkspaceMode::Inherit);
    assert!(receipt.worktree_path().starts_with(&harness.worktrees_root));

    // Clean read-only capture succeeds with non-divergent output_commit_oid == input_commit_oid.
    let clean_capture = capture_dag_run_member_output(
        &harness.layout,
        harness.dag_run_id,
        verifier,
        TimestampMillis::new(1_500)?,
    )?;
    assert_eq!(
        clean_capture.output_commit_oid(),
        clean_capture.input_commit_oid()
    );
    assert!(clean_capture.changed_paths().is_empty());

    // Passing an Inherit receipt to converge_dag_run_candidates fails closed.
    let converge_err = converge_dag_run_candidates(
        &harness.layout,
        harness.dag_run_id,
        &[clean_capture],
        TimestampMillis::new(1_600)?,
    );
    assert!(matches!(
        converge_err,
        Err(DagRunWorkspaceError::InheritCannotContributeCandidate { member_id, .. })
            if member_id == verifier
    ));

    // Mutating any file in the Inherit worktree causes capture_dag_run_member_output to fail closed.
    fs::write(
        receipt.worktree_path().join("src/lib.rs"),
        "pub fn val() -> u32 { 999 }\n",
    )?;
    let mutated_err = capture_dag_run_member_output(
        &harness.layout,
        harness.dag_run_id,
        verifier,
        TimestampMillis::new(2_000)?,
    );
    assert!(matches!(
        mutated_err,
        Err(DagRunWorkspaceError::InheritWorkspaceMutated { changed_paths, .. })
            if changed_paths == vec!["src/lib.rs".to_owned()]
    ));
    Ok(())
}

#[test]
fn parallel_share_and_branch_three_way_merge_convergence_and_preimage_cas_settlement()
-> Result<(), Box<dyn std::error::Error>> {
    let harness = DagRunWorkspaceTestHarness::new(
        "converge",
        &[
            ("shared.txt", "line1\nline2\nline3\nline4\nline5\n"),
            ("obsolete.txt", "delete me\n"),
        ],
    )?;
    let (m_share, m_branch, m_verifier) = (member(101), member(102), member(103));
    let ws_share = harness.provision(m_share, DagRunWorkspaceMode::Share, None, 1_000)?;
    let ws_branch = harness.provision(m_branch, DagRunWorkspaceMode::Branch, None, 1_000)?;
    assert!(ws_branch.worktree_path().join(".git").is_dir());
    assert!(!ws_share.worktree_path().join(".git").exists());

    populate_parallel_share_and_branch_edits(&ws_share, &ws_branch)?;
    let out_share = capture_dag_run_member_output(
        &harness.layout,
        harness.dag_run_id,
        m_share,
        TimestampMillis::new(2_000)?,
    )?;
    let out_branch = capture_dag_run_member_output(
        &harness.layout,
        harness.dag_run_id,
        m_branch,
        TimestampMillis::new(2_100)?,
    )?;
    assert_ne!(out_share.diff_digest(), [0_u8; 32]);
    assert_ne!(out_branch.diff_digest(), [0_u8; 32]);

    let DagRunConvergenceOutcome::Converged {
        converged_commit_oid,
        converged_tree_blake3,
        converged_diff_digest,
        changed_files,
    } = converge_dag_run_candidates(
        &harness.layout,
        harness.dag_run_id,
        &[out_share, out_branch],
        TimestampMillis::new(2_500)?,
    )?
    else {
        return Err("expected Converged outcome".into());
    };
    assert_eq!(
        changed_files,
        vec!["branch.rs", "obsolete.txt", "share.rs", "shared.txt"]
    );

    let verifier_ws = harness.provision(
        m_verifier,
        DagRunWorkspaceMode::Inherit,
        Some(&converged_commit_oid),
        2_600,
    )?;
    assert_eq!(verifier_ws.initial_tree_blake3(), converged_tree_blake3);
    assert_eq!(
        fs::read_to_string(verifier_ws.worktree_path().join("shared.txt"))?,
        "line1-share\nline2\nline3\nline4\nline5-branch\n"
    );

    verify_preimage_cas_and_settlement(
        &harness,
        &converged_commit_oid,
        &converged_tree_blake3,
        converged_diff_digest,
    )?;

    purge_dag_run_workspaces(
        &harness.layout,
        &harness.worktrees_root,
        harness.workspace_id,
        harness.dag_run_id,
    )?;
    assert!(!dag_run_metadata_dir(&harness.layout, harness.dag_run_id).exists());
    Ok(())
}

fn populate_parallel_share_and_branch_edits(
    ws_share: &DagRunWorkspaceReceipt,
    ws_branch: &DagRunWorkspaceReceipt,
) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(
        ws_share.worktree_path().join("shared.txt"),
        "line1-share\nline2\nline3\nline4\nline5\n",
    )?;
    fs::write(
        ws_share.worktree_path().join("share.rs"),
        "pub const SHARE: u32 = 1;\n",
    )?;
    fs::remove_file(ws_share.worktree_path().join("obsolete.txt"))?;

    fs::write(
        ws_branch.worktree_path().join("shared.txt"),
        "line1\nline2\nline3\nline4\nline5-branch\n",
    )?;
    fs::write(
        ws_branch.worktree_path().join("branch.rs"),
        "pub const BRANCH: u32 = 2;\n",
    )?;
    run_git_in_workdir(
        ws_branch.worktree_path(),
        &["add", "-A"],
        TimestampMillis::new(1_500)?,
    )?;
    run_git_in_workdir(
        ws_branch.worktree_path(),
        &["commit", "-q", "-m", "branch work"],
        TimestampMillis::new(1_500)?,
    )?;
    Ok(())
}

fn verify_preimage_cas_and_settlement(
    harness: &DagRunWorkspaceTestHarness,
    converged_commit_oid: &str,
    converged_tree_blake3: &str,
    converged_diff_digest: [u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(
        harness.workspace_root.join("shared.txt"),
        "external dirty edit\n",
    )?;
    let cas_err = settle_dag_run_workspace(
        &harness.layout,
        "dag-run-settle-1",
        harness.dag_run_id,
        converged_commit_oid,
        converged_diff_digest,
        TimestampMillis::new(3_000)?,
    );
    assert!(matches!(
        cas_err,
        Err(DagRunWorkspaceError::SettlementBaselineConflict { modified_paths, .. })
            if modified_paths == vec!["shared.txt".to_owned()]
    ));

    fs::write(
        harness.workspace_root.join("shared.txt"),
        "line1\nline2\nline3\nline4\nline5\n",
    )?;
    let receipt = settle_dag_run_workspace(
        &harness.layout,
        "dag-run-settle-1",
        harness.dag_run_id,
        converged_commit_oid,
        converged_diff_digest,
        TimestampMillis::new(3_500)?,
    )?;
    assert_eq!(receipt.state(), SettlementJournalState::Applied);
    assert_eq!(receipt.settled_tree_blake3(), converged_tree_blake3);
    assert_eq!(receipt.converged_diff_digest(), converged_diff_digest);
    assert_eq!(
        fs::read_to_string(harness.workspace_root.join("shared.txt"))?,
        "line1-share\nline2\nline3\nline4\nline5-branch\n"
    );
    assert_eq!(
        fs::read_to_string(harness.workspace_root.join("share.rs"))?,
        "pub const SHARE: u32 = 1;\n"
    );
    assert_eq!(
        fs::read_to_string(harness.workspace_root.join("branch.rs"))?,
        "pub const BRANCH: u32 = 2;\n"
    );
    assert!(!harness.workspace_root.join("obsolete.txt").exists());
    assert_eq!(
        inspect_dag_run_settlement(&harness.layout, harness.dag_run_id)?,
        Some(receipt)
    );
    Ok(())
}

#[test]
fn parallel_share_merge_conflict_returns_typed_conflict_without_mutating_workspace()
-> Result<(), Box<dyn std::error::Error>> {
    let harness = DagRunWorkspaceTestHarness::new("conflict", &[("shared.txt", "baseline\n")])?;
    let (m1, m2) = (member(201), member(202));
    let ws1 = harness.provision(m1, DagRunWorkspaceMode::Share, None, 1_000)?;
    let ws2 = harness.provision(m2, DagRunWorkspaceMode::Share, None, 1_000)?;
    fs::write(ws1.worktree_path().join("shared.txt"), "member 1 edit\n")?;
    fs::write(
        ws2.worktree_path().join("shared.txt"),
        "member 2 conflict\n",
    )?;

    let out1 = capture_dag_run_member_output(
        &harness.layout,
        harness.dag_run_id,
        m1,
        TimestampMillis::new(2_000)?,
    )?;
    let out2 = capture_dag_run_member_output(
        &harness.layout,
        harness.dag_run_id,
        m2,
        TimestampMillis::new(2_100)?,
    )?;

    let outcome = converge_dag_run_candidates(
        &harness.layout,
        harness.dag_run_id,
        &[out1, out2],
        TimestampMillis::new(2_500)?,
    )?;
    match outcome {
        DagRunConvergenceOutcome::Conflict {
            conflicting_member_id,
            details,
        } => {
            assert_eq!(conflicting_member_id, m2);
            assert!(!details.is_empty());
        }
        DagRunConvergenceOutcome::Converged { .. } => {
            return Err("expected Conflict outcome".into());
        }
    }
    assert_eq!(
        fs::read_to_string(harness.workspace_root.join("shared.txt"))?,
        "baseline\n"
    );
    Ok(())
}

#[test]
fn capture_member_output_rejects_hardlink_and_purges_scratch_target()
-> Result<(), Box<dyn std::error::Error>> {
    struct ScratchTargetCase {
        seed: u128,
        mode: DagRunWorkspaceMode,
        at_ms: i64,
        plant: fn(&Path) -> io::Result<()>,
    }

    let harness =
        DagRunWorkspaceTestHarness::new("security-capture", &[("src/app.rs", "pub fn ok() {}\n")])?;
    // Regression: local `<workspace_root>/target` must not break baseline capture.
    fs::create_dir_all(harness.workspace_root.join("target/debug"))?;
    fs::write(
        harness.workspace_root.join("target/debug/local.bin"),
        "keep\n",
    )?;

    // Hardlink escape inside Share external worktree fails closed without completing.
    let m_hardlink = member(401);
    let ws_hardlink = harness.provision(m_hardlink, DagRunWorkspaceMode::Share, None, 1_000)?;
    let outside_secret = harness.worktrees_root.join("secret-id.key");
    fs::write(&outside_secret, "SECRET_MATERIAL\n")?;
    fs::hard_link(
        &outside_secret,
        ws_hardlink.worktree_path().join("src/in_scope.txt"),
    )?;
    let hardlink_err = capture_dag_run_member_output(
        &harness.layout,
        harness.dag_run_id,
        m_hardlink,
        TimestampMillis::new(1_100)?,
    );
    assert!(matches!(
        hardlink_err,
        Err(DagRunWorkspaceError::UnsupportedWorkspaceEntry { path })
            if path == "src/in_scope.txt"
    ));
    assert!(
        inspect_dag_run_member_workspace(&harness.layout, harness.dag_run_id, m_hardlink)?
            .and_then(|receipt| receipt.completed().cloned())
            .is_none()
    );

    let cases = [
        ScratchTargetCase {
            seed: 402,
            mode: DagRunWorkspaceMode::Share,
            at_ms: 1_200,
            plant: |worktree| {
                fs::create_dir_all(worktree.join("target/debug"))?;
                fs::write(worktree.join("target/debug/crate.rlib"), "scratch\n")
            },
        },
        ScratchTargetCase {
            seed: 403,
            mode: DagRunWorkspaceMode::Branch,
            at_ms: 1_400,
            plant: |worktree| fs::write(worktree.join("target"), "scratch-file\n"),
        },
        ScratchTargetCase {
            seed: 404,
            mode: DagRunWorkspaceMode::Inherit,
            at_ms: 1_600,
            plant: |worktree| symlink("/nonexistent/target-escape", worktree.join("target")),
        },
    ];
    for case in cases {
        let member_id = member(case.seed);
        let ws = harness.provision(member_id, case.mode, None, case.at_ms)?;
        (case.plant)(ws.worktree_path())?;
        let target_err = capture_dag_run_member_output(
            &harness.layout,
            harness.dag_run_id,
            member_id,
            TimestampMillis::new(case.at_ms + 100)?,
        );
        assert!(matches!(
            target_err,
            Err(DagRunWorkspaceError::UnsupportedWorkspaceEntry { path }) if path == "target"
        ));
        assert!(!ws.worktree_path().exists());
    }

    // Local `<workspace_root>/target` must remain intact.
    assert_eq!(
        fs::read_to_string(harness.workspace_root.join("target/debug/local.bin"))?,
        "keep\n"
    );
    Ok(())
}
