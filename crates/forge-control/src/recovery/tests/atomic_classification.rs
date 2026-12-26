//! Lease expiry of startup recovery.

use super::*;

#[test]
fn maintenance_expired_before_classification_changes_no_activity()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture("atomic-expired-claim")?;
    let scope = resolved_scope(&fixture.control, fixture.location_id)?;
    let activity_id = ActivityId::from_uuid(Uuid::from_u128(0xAC11));
    let _bootstrapped = fixture.control.bootstrap_activity(
        &scope,
        activity_id,
        runtime_id(0xAC12),
        timestamp(1)?,
        timestamp(5)?,
    )?;
    let before_activity = seed_store(&fixture.root)?
        .get_activity(activity_id)?
        .ok_or("activity missing")?;
    let mut request = maintenance_request(&scope, 0xAC14, 100)?;
    request.classify_at = timestamp(1_100)?;
    let result = fixture.control.run_recovery_maintenance(&request);
    assert!(
        result.is_err(),
        "classification accepted an expired recovery lease"
    );
    let store = seed_store(&fixture.root)?;
    assert_eq!(store.get_activity(activity_id)?, Some(before_activity));
    drop(store);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}
