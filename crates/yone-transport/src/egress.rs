//! Explicit per-instance / per-task egress policy.
//!
//! Compiling the `controlled-egress` feature only makes the controlled APIs
//! available; it never changes ordinary dialing. Every network-creating
//! operation receives an explicit policy: `Ordinary` keeps the original OS
//! dial path, while `Controlled` carries a pinned immutable publication epoch
//! and every actual dial is approved under that epoch.

use std::fmt;

/// Egress policy carried by an instance and by each task it creates.
#[derive(Clone, Default)]
pub enum EgressPolicy {
    /// Original OS dial path (the default for every ordinary instance).
    #[default]
    Ordinary,
    /// Explicit controlled egress pinned to one publication epoch.
    #[cfg(feature = "controlled-egress")]
    Controlled(crate::controlled_egress::ControlledEgressContext),
}

impl fmt::Debug for EgressPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ordinary => f.write_str("EgressPolicy::Ordinary"),
            #[cfg(feature = "controlled-egress")]
            Self::Controlled(context) => f
                .debug_tuple("EgressPolicy::Controlled")
                .field(context)
                .finish(),
        }
    }
}

impl EgressPolicy {
    /// Explicit ordinary policy.
    pub fn ordinary() -> Self {
        Self::Ordinary
    }

    /// Explicit controlled policy bound to `context`.
    #[cfg(feature = "controlled-egress")]
    pub fn controlled(context: crate::controlled_egress::ControlledEgressContext) -> Self {
        Self::Controlled(context)
    }

    /// Whether this policy selects the ordinary OS dial path.
    pub fn is_ordinary(&self) -> bool {
        matches!(self, Self::Ordinary)
    }

    /// Pinned controlled context, when this policy is controlled.
    #[cfg(feature = "controlled-egress")]
    pub fn controlled_context(&self) -> Option<&crate::controlled_egress::ControlledEgressContext> {
        match self {
            Self::Controlled(context) => Some(context),
            Self::Ordinary => None,
        }
    }
}
