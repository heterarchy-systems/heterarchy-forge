//! `location.remove`: take one Location out of the listing. Files are never
//! touched, so `list_only` is the only accepted mode.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use forge_control::ForgeControlClient;
use forge_domain::{LocationId, LocationRevision, LocationState, RegisteredLocation};
use serde::Deserialize;
use serde_json::{Value, json};
use std::os::unix::ffi::OsStrExt;
use uuid::Uuid;

use super::{Command, ParseResult};
use crate::error::{ForgeError, LocationRemovalReadbackMode, ReadbackHint};

pub(super) const fn readback_hint(
    location_id: LocationId,
    expected_revision: LocationRevision,
) -> ReadbackHint {
    ReadbackHint::LocationRemoval {
        location_id: location_id.into_uuid(),
        expected_revision: expected_revision.get(),
        mode: LocationRemovalReadbackMode::ListOnly,
        expected_root_fingerprint: None,
        expected_state: None,
    }
}

pub(super) fn parse(request_id: Uuid, payload: &Value) -> ParseResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        location_id: Uuid,
        expected_revision: i64,
        #[serde(rename = "mode")]
        _mode: Mode,
    }
    #[derive(Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    enum Mode {
        ListOnly,
    }
    let body: Body = super::parse_body(payload, "location.remove payload is invalid")?;
    if body.location_id.is_nil() {
        return Err(ForgeError::invalid_input("Location id must not be nil"));
    }
    Ok(Command::LocationRemove {
        request_id,
        location_id: LocationId::from_uuid(body.location_id),
        expected_revision: super::decode_location_revision(body.expected_revision)?,
    })
}

pub(super) fn execute(
    client: &ForgeControlClient,
    location_id: LocationId,
    expected_revision: LocationRevision,
) -> Result<Value, ForgeError> {
    let location = client
        .location_remove(location_id, expected_revision)
        .map_err(|error| ForgeError::from_control_client_error(&error))?;
    project(location_id, expected_revision, &location)
}

/// A reply that does not show this request's removal leaves its outcome unknown.
fn project(
    location_id: LocationId,
    expected_revision: LocationRevision,
    location: &RegisteredLocation,
) -> Result<Value, ForgeError> {
    let revision_matches = location.revision() == expected_revision
        || expected_revision
            .checked_next()
            .is_ok_and(|next| location.revision() == next);
    if location.id() != location_id
        || location.state() != LocationState::Disabled
        || !revision_matches
    {
        return Err(ForgeError::unknown_outcome(Some(readback_hint(
            location_id,
            expected_revision,
        ))));
    }
    Ok(json!({
        "location": {
            "location_id": location.id().into_uuid(),
            "display_name": location.name().as_str(),
            "root_path_base64": URL_SAFE_NO_PAD.encode(location.root().as_path().as_os_str().as_bytes()),
            "revision": location.revision().get(),
            "state": super::location_state_name(location.state()),
            "created_at_ms": location.created_at().get(),
            "updated_at_ms": location.updated_at().get(),
        },
        "cleanup": "listing_only",
        "retry_authorized": false,
        "request_equivalence_proven": false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use forge_domain::{LocationName, LocationRoot, TimestampMillis};

    const LOCATION: LocationId = LocationId::from_uuid(Uuid::from_u128(1));

    fn location(state: LocationState, revision: i64) -> Result<RegisteredLocation, ForgeError> {
        Ok(RegisteredLocation::from_parts_with_revision(
            LOCATION,
            LocationName::new("test Location").map_err(|_| ForgeError::internal())?,
            LocationRoot::from_canonical(std::path::PathBuf::from("/tmp/test-location"))
                .map_err(|_| ForgeError::internal())?,
            state,
            TimestampMillis::new(1).map_err(|_| ForgeError::internal())?,
            TimestampMillis::new(2).map_err(|_| ForgeError::internal())?,
            LocationRevision::new(revision).map_err(|_| ForgeError::internal())?,
        ))
    }

    #[test]
    fn parser_accepts_only_list_only_for_a_real_location() {
        let valid = json!({
            "location_id": LOCATION.into_uuid(),
            "expected_revision": 1,
            "mode": {"kind": "list_only"},
        });
        assert!(parse(Uuid::nil(), &valid).is_ok());
        for (field, value) in [
            ("location_id", json!(Uuid::nil())),
            ("expected_revision", json!(0)),
            ("unexpected", json!(true)),
            ("mode", json!({"kind": "purge_missing"})),
            (
                "mode",
                json!({
                    "kind": "delete_state",
                    "expected_root_fingerprint": "00".repeat(16),
                    "expected_state": {"kind": "absent"},
                }),
            ),
        ] {
            let mut payload = valid.clone();
            payload[field] = value;
            assert!(
                parse(Uuid::nil(), &payload)
                    .is_err_and(|error| error.code() == ErrorCode::InvalidInput),
                "{field} must be rejected"
            );
        }
    }

    #[test]
    fn a_reply_that_does_not_show_the_removal_is_unknown_with_exact_readback()
    -> Result<(), Box<dyn std::error::Error>> {
        let expected = LocationRevision::new(1)?;
        for reply in [
            location(LocationState::Enabled, 1)?,
            location(LocationState::Disabled, 3)?,
        ] {
            let error = project(LOCATION, expected, &reply)
                .err()
                .ok_or("an unproven removal must not succeed")?;
            assert_eq!(error.code(), ErrorCode::UnknownOutcome);
            assert_eq!(
                serde_json::to_value(&error)?["readback"],
                json!({
                    "kind": "location_removal",
                    "location_id": LOCATION.into_uuid(),
                    "expected_revision": 1,
                    "mode": "list_only",
                    "expected_root_fingerprint": null,
                    "expected_state": null,
                })
            );
        }
        Ok(())
    }
}
