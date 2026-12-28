//! Pure health-observation vocabulary. No probe, storage, network or policy implementation.
use serde::{Deserialize, Serialize};

/// Stable wire values for an observation. Unknown is not a confirmed failure.
/// Choosing severity precedence or declaring an incident is consumer policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    /// Observed normal.
    Healthy,
    /// Observed impaired, not a confirmed outage.
    Degraded,
    /// Observed failed.
    Unhealthy,
    /// No conclusive observation.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::HealthStatus;

    #[test]
    fn documented_wire_values_round_trip() {
        use HealthStatus::{Degraded, Healthy, Unhealthy, Unknown};
        for (value, wire) in [
            (Healthy, "\"healthy\""),
            (Degraded, "\"degraded\""),
            (Unhealthy, "\"unhealthy\""),
            (Unknown, "\"unknown\""),
        ] {
            assert_eq!(serde_json::to_string(&value).unwrap(), wire);
            assert_eq!(serde_json::from_str::<HealthStatus>(wire).unwrap(), value);
        }
    }

    #[test]
    fn unrecognized_wire_values_are_not_unknown_observations() {
        for wire in ["\"down\"", "\"Unknown\"", "null", "42"] {
            assert!(serde_json::from_str::<HealthStatus>(wire).is_err());
        }
    }
}
