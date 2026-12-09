//! The policy: turn an evidence score into a decision, gated by the operating mode.

/// Operating mode. ADR-005: early deployments run `ObservationOnly`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Observe and log only — never enforce. The safe default while accuracy is being measured.
    ObservationOnly,
    /// Raise alerts, but still do not contain automatically.
    Alert,
    /// Full automatic containment once evidence crosses the threshold.
    Auto,
}

/// What the engine recommends for a correlation key at this moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// Logged for review; no action taken (what ObservationOnly returns at any score).
    Observe,
    Alert,
    Contain,
}

#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub mode: Mode,
    pub alert_at: u32,
    pub contain_at: u32,
}

impl Policy {
    pub fn new(mode: Mode) -> Self {
        Policy {
            mode,
            alert_at: 7,    // one High signal
            contain_at: 15, // one Critical, or High + Medium + ...
        }
    }

    /// Map a score to a decision. ADR-005 is enforced here: in `ObservationOnly` the worst
    /// outcome is `Observe`, no matter how high the score climbs.
    pub fn decide(&self, score: u32) -> Decision {
        if score >= self.contain_at {
            match self.mode {
                Mode::Auto => Decision::Contain,
                Mode::Alert => Decision::Alert,
                Mode::ObservationOnly => Decision::Observe,
            }
        } else if score >= self.alert_at {
            match self.mode {
                Mode::ObservationOnly => Decision::Observe,
                _ => Decision::Alert,
            }
        } else {
            Decision::Allow
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_only_never_contains() {
        let p = Policy::new(Mode::ObservationOnly);
        assert_eq!(p.decide(0), Decision::Allow);
        assert_eq!(p.decide(7), Decision::Observe);
        assert_eq!(p.decide(1_000), Decision::Observe);
    }

    #[test]
    fn auto_escalates_with_score() {
        let p = Policy::new(Mode::Auto);
        assert_eq!(p.decide(0), Decision::Allow);
        assert_eq!(p.decide(7), Decision::Alert);
        assert_eq!(p.decide(15), Decision::Contain);
    }

    #[test]
    fn alert_mode_warns_but_does_not_contain() {
        let p = Policy::new(Mode::Alert);
        assert_eq!(p.decide(15), Decision::Alert);
    }
}
