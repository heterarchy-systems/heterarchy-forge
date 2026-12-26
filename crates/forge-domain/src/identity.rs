//! Opaque UUID identities. An identity is never a credential.
//!
//! The Activity, Agent, DAG, Goal and principal identities belong to
//! Orchestration, which builds against this crate by path.

use std::fmt;

use uuid::Uuid;

macro_rules! uuid_identities {
    ($($(#[$meta:meta])* $name:ident,)+) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
            pub struct $name(Uuid);

            impl $name {
                pub const fn from_uuid(value: Uuid) -> Self {
                    Self(value)
                }

                pub const fn into_uuid(self) -> Uuid {
                    self.0
                }
            }

            impl fmt::Display for $name {
                fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    self.0.fmt(formatter)
                }
            }
        )+
    };
}

uuid_identities! {
    /// Owner-approved Location.
    LocationId,
    /// Durable Workspace.
    WorkspaceId,
    /// Forge backend authority, not a URL, process or runtime instance.
    #[must_use]
    ForgeBackendId,
    /// Orchestration issuer of one admission grant.
    #[must_use]
    OrchestrationIssuerId,
    ActivityId,
    AgentAssignmentId,
    /// Logical Agent session. It exists before any Workspace attachment.
    #[must_use]
    AgentSessionId,
    DagNodeId,
    GoalId,
    /// Directly issued local token.
    DirectTokenId,
    /// Durable OAuth grant.
    OAuthGrantId,
}
