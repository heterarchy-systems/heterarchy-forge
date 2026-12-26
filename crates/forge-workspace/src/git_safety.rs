//! The Git executable Forge runs.

/// Pinned Git executable used for all Forge-owned Git operations.
///
/// macOS uses the Command Line Tools binary directly, avoiding the xcrun shim.
/// Linux uses the system Git binary provisioned in the container image.
/// Neither platform resolves Git through the caller's PATH; every call keeps
/// its environment explicitly bounded.
#[cfg(not(target_os = "linux"))]
pub const FORGE_GIT_PROGRAM: &str = "/Library/Developer/CommandLineTools/usr/bin/git";
#[cfg(target_os = "linux")]
pub const FORGE_GIT_PROGRAM: &str = "/usr/bin/git";
