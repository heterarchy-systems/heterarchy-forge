//! Removal of a Location from the list. Project files and Workspace state
//! are never touched.

use forge_domain::{
    LocationId, LocationRevision, LocationState, RegisteredLocation, SetLocationState,
    TimestampMillis,
};

use crate::service::map_location_error;
use crate::{ControlError, ForgeControl};

impl ForgeControl {
    /// Disable one Location at its expected revision. An already disabled
    /// Location is returned unchanged.
    pub fn location_remove(
        &mut self,
        id: LocationId,
        expected_revision: LocationRevision,
        observed_at: TimestampMillis,
    ) -> Result<RegisteredLocation, ControlError> {
        let location = self
            .locations
            .get_current_location(id, expected_revision)
            .map_err(map_location_error)?;
        if location.state() == LocationState::Disabled {
            return Ok(location);
        }
        self.locations
            .set_location_state(&SetLocationState::new(
                location.id(),
                location.revision(),
                LocationState::Disabled,
                observed_at,
            ))
            .map_err(map_location_error)
    }
}
