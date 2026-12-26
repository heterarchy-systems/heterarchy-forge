//! Closed command operation set shared with Orchestration.

/// One source for the closed operation names, parser and capability ordering.
macro_rules! define_command_ops {
    ($( $variant:ident => $name:literal, )+) => {
        /// Closed operation set over existing Forge control capabilities.
        #[must_use]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum CommandOp {
            $( $variant, )+
        }

        impl CommandOp {
            /// Canonical operation string in the envelope and capability document.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            pub fn parse(value: &str) -> Option<Self> {
                match value {
                    $( $name => Some(Self::$variant), )+
                    _ => None,
                }
            }

            /// All supported operations in capability-document order.
            pub const ALL: [Self; [$( stringify!($variant), )+].len()] = [
                $( Self::$variant, )+
            ];
        }
    };
}

define_command_ops! {
    LocationRemove => "location.remove",
    LocationList => "location.list",
    WorkspaceResolve => "workspace.resolve",
    WorkspaceRegister => "workspace.register",
    WorkspaceRegistrationProbe => "workspace.registration_probe",
    WorkspaceInventory => "workspace.inventory",
    WorkspaceFind => "workspace.find",
    LocationRegister => "location.register",
}
