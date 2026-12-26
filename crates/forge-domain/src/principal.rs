//! Stable authenticated identities used by durable Agent and Coordinator
//! authority.
//!
//! A principal is an identity, not a credential. Direct token and OAuth grant
//! identities stay distinct so a rotated access token cannot replace the durable
//! grant that owns an attachment.

use crate::identity::{DirectTokenId, OAuthGrantId};

/// Stable authentication identity for one FORGE participant.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AuthenticatedPrincipal {
    /// The in-process/bounded stdio transport established by FORGE itself.
    TrustedStdio,
    /// A directly issued local token identity.
    DirectToken(DirectTokenId),
    /// A durable OAuth grant identity.  Access tokens issued for the grant
    /// may rotate without changing this principal.
    OAuthGrant(OAuthGrantId),
}

impl AuthenticatedPrincipal {
    /// Returns the direct token identity, if this principal is token based.
    pub const fn direct_token_id(self) -> Option<DirectTokenId> {
        match self {
            Self::DirectToken(id) => Some(id),
            Self::TrustedStdio | Self::OAuthGrant(_) => None,
        }
    }

    /// Whether this identity was established by the trusted stdio boundary.
    pub const fn is_trusted_stdio(self) -> bool {
        matches!(self, Self::TrustedStdio)
    }
}
