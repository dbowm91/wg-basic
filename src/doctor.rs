//! Read-only operator diagnostics shared by the `doctor` command and tests.
//!
//! A report contains only bounded, product-owned descriptions. Backend errors
//! are classified at their boundary and are never copied into this model.

use serde::{Deserialize, Serialize};

const MAX_TEXT: usize = 240;

/// Returns whether an SQLite `major.minor.patch` version meets a minimum.
pub fn sqlite_version_at_least(version: &str, minimum: (u32, u32, u32)) -> bool {
    let mut parts = version.split('.');
    let Some(major) = parts.next().and_then(|part| part.parse::<u32>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|part| part.parse::<u32>().ok()) else {
        return false;
    };
    let Some(patch) = parts.next().and_then(|part| part.parse::<u32>().ok()) else {
        return false;
    };
    (major, minor, patch) >= minimum
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorDisposition {
    Pass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckId {
    State,
    Sqlite,
    Netd,
    WireGuard,
    Rtnetlink,
    Nftables,
    ListenPort,
    Product,
    Convergence,
    RecoveryArtifacts,
    ServiceLease,
    HttpPolicy,
    Forwarding,
    Ipv6Forwarding,
    NetworkOwnership,
    RoutedLan,
    /// The gateway's prerequisite verdict.
    ///
    /// A gateway policy is the one mode the product writes for, so its check
    /// names the administrator's PF attachment and the translation the policy
    /// declares.
    Gateway,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorCheck {
    pub id: DoctorCheckId,
    pub disposition: DoctorDisposition,
    pub summary: String,
    pub evidence: String,
    pub remediation: String,
    /// The exact packet-filter rules the operator has to install.
    ///
    /// The summary, evidence and remediation strings are bounded, and a
    /// routed LAN's rule set outgrows that bound: a policy with more than
    /// one source and destination renders more rules than fit in a bounded
    /// string, and a truncated rule is not a rule an operator can install.
    /// The rules therefore travel as structured data, bounded by the policy's
    /// own destination limit rather than by a text length.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_filter_rules: Vec<String>,
}

impl DoctorCheck {
    pub fn new(
        id: DoctorCheckId,
        disposition: DoctorDisposition,
        summary: impl Into<String>,
        evidence: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            id,
            disposition,
            summary: bounded(summary.into()),
            evidence: bounded(evidence.into()),
            remediation: bounded(remediation.into()),
            required_filter_rules: Vec::new(),
        }
    }

    /// Attaches the exact rules the operator has to install.
    pub fn with_required_filter_rules(mut self, rules: Vec<String>) -> Self {
        self.required_filter_rules = rules;
        self
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorReport {
    pub version: String,
    pub overall: DoctorDisposition,
    pub checks: Vec<DoctorCheck>,
}

fn disposition_rank(value: DoctorDisposition) -> u8 {
    match value {
        DoctorDisposition::Pass => 0,
        DoctorDisposition::Warn => 1,
        DoctorDisposition::Unknown => 2,
        DoctorDisposition::Fail => 3,
    }
}

impl DoctorReport {
    /// Builds a report, merging repeated check ids.
    ///
    /// Several probes run once per interface and therefore share an id. The
    /// report must keep the worst disposition among them (a later failure cannot
    /// hide behind an earlier pass), while preserving first-seen order and the
    /// union of required filter rules so no operator instruction is lost.
    pub fn new(checks: Vec<DoctorCheck>) -> Self {
        let mut merged: Vec<DoctorCheck> = Vec::with_capacity(checks.len());
        for check in checks {
            if let Some(existing) = merged.iter_mut().find(|existing| existing.id == check.id) {
                for rule in check.required_filter_rules {
                    if !existing.required_filter_rules.contains(&rule) {
                        existing.required_filter_rules.push(rule);
                    }
                }
                if disposition_rank(check.disposition) > disposition_rank(existing.disposition) {
                    existing.disposition = check.disposition;
                    existing.summary = check.summary;
                    existing.evidence = check.evidence;
                    existing.remediation = check.remediation;
                }
            } else {
                merged.push(check);
            }
        }
        let overall = merged
            .iter()
            .fold(DoctorDisposition::Pass, |current, check| {
                if disposition_rank(check.disposition) > disposition_rank(current) {
                    check.disposition
                } else {
                    current
                }
            });
        Self {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            overall,
            checks: merged,
        }
    }

    /// Exit status contract: clean=0, attention=1, required failure=2.
    pub fn exit_code(&self) -> i32 {
        match self.overall {
            DoctorDisposition::Pass => 0,
            DoctorDisposition::Warn | DoctorDisposition::Unknown => 1,
            DoctorDisposition::Fail => 2,
        }
    }

    /// Exit status when advisory diagnostics may be allowed through.
    ///
    /// The serve unit's pre-start check passes `--allow-warnings` so
    /// recoverable advisories — including an interface that has not been
    /// observed yet before the first reconcile — do not prevent the management
    /// service from starting to reconcile them. A required failure still
    /// blocks startup.
    pub fn exit_code_allowing_warnings(&self, allow_warnings: bool) -> i32 {
        if allow_warnings
            && matches!(
                self.overall,
                DoctorDisposition::Warn | DoctorDisposition::Unknown
            )
        {
            0
        } else {
            self.exit_code()
        }
    }

    pub fn render_human(&self) -> String {
        let mut output = format!("wg-basic doctor: {:?}\n", self.overall);
        for check in &self.checks {
            output.push_str(&format!(
                "{:?} {:?}: {}\n  evidence: {}\n  next: {}\n",
                check.disposition, check.id, check.summary, check.evidence, check.remediation
            ));
            if !check.required_filter_rules.is_empty() {
                output.push_str("  required rules:\n");
                for rule in &check.required_filter_rules {
                    output.push_str(&format!("    {rule}\n"));
                }
            }
        }
        output
    }
}

fn bounded(value: String) -> String {
    value.chars().take(MAX_TEXT).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_aggregates_disposition_and_caps_text() {
        let report = DoctorReport::new(vec![DoctorCheck::new(
            DoctorCheckId::Netd,
            DoctorDisposition::Unknown,
            "x".repeat(500),
            "bounded evidence",
            "start netd",
        )]);
        assert_eq!(report.overall, DoctorDisposition::Unknown);
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.checks[0].summary.len(), MAX_TEXT);
    }

    #[test]
    fn allow_warnings_treats_warnings_and_unknown_as_advisory_only() {
        fn report(disposition: DoctorDisposition) -> DoctorReport {
            DoctorReport::new(vec![DoctorCheck::new(
                DoctorCheckId::Netd,
                disposition,
                "check",
                "evidence",
                "remediation",
            )])
        }
        for disposition in [DoctorDisposition::Warn, DoctorDisposition::Unknown] {
            assert_eq!(report(disposition).exit_code(), 1, "{disposition:?}");
            assert_eq!(report(disposition).exit_code_allowing_warnings(false), 1);
            assert_eq!(
                report(disposition).exit_code_allowing_warnings(true),
                0,
                "{disposition:?}"
            );
        }
        assert_eq!(
            report(DoctorDisposition::Pass).exit_code_allowing_warnings(true),
            0
        );
        assert_eq!(
            report(DoctorDisposition::Fail).exit_code_allowing_warnings(true),
            2,
            "a required failure still blocks startup"
        );
    }

    #[test]
    fn required_failure_has_exit_code_two() {
        let report = DoctorReport::new(vec![DoctorCheck::new(
            DoctorCheckId::State,
            DoctorDisposition::Fail,
            "invalid",
            "integrity check failed",
            "restore a verified backup",
        )]);
        assert_eq!(report.exit_code(), 2);
    }

    #[test]
    fn duplicate_check_ids_merge_to_the_worst_disposition() {
        let report = DoctorReport::new(vec![
            DoctorCheck::new(
                DoctorCheckId::WireGuard,
                DoctorDisposition::Pass,
                "interface a is healthy",
                "evidence a",
                "none",
            ),
            DoctorCheck::new(
                DoctorCheckId::WireGuard,
                DoctorDisposition::Fail,
                "interface b failed",
                "evidence b",
                "repair b",
            ),
        ]);
        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.checks[0].disposition, DoctorDisposition::Fail);
        assert_eq!(report.checks[0].summary, "interface b failed");
        assert_eq!(report.overall, DoctorDisposition::Fail);
    }

    #[test]
    fn duplicate_checks_keep_worse_text_and_union_rules() {
        let report = DoctorReport::new(vec![
            DoctorCheck::new(
                DoctorCheckId::Gateway,
                DoctorDisposition::Fail,
                "gateway failed",
                "bad evidence",
                "fix gateway",
            )
            .with_required_filter_rules(vec!["rule-b".to_owned()]),
            DoctorCheck::new(
                DoctorCheckId::Gateway,
                DoctorDisposition::Pass,
                "gateway is healthy",
                "good evidence",
                "none",
            )
            .with_required_filter_rules(vec!["rule-a".to_owned(), "rule-b".to_owned()]),
        ]);
        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.checks[0].disposition, DoctorDisposition::Fail);
        assert_eq!(report.checks[0].summary, "gateway failed");
        assert_eq!(
            report.checks[0].required_filter_rules,
            vec!["rule-b".to_owned(), "rule-a".to_owned()]
        );
    }

    #[test]
    fn sqlite_runtime_floor_parses_numeric_components() {
        assert!(sqlite_version_at_least("3.51.3", (3, 51, 3)));
        assert!(sqlite_version_at_least("3.53.2", (3, 51, 3)));
        assert!(!sqlite_version_at_least("3.51.2", (3, 51, 3)));
        assert!(!sqlite_version_at_least("3.x.9", (3, 51, 3)));
        assert!(!sqlite_version_at_least("3.51", (3, 51, 3)));
    }

    #[test]
    fn report_json_is_one_secret_free_serialized_value() {
        let report = DoctorReport::new(vec![DoctorCheck::new(
            DoctorCheckId::State,
            DoctorDisposition::Pass,
            "state is safe",
            "schema 4",
            "none",
        )]);
        let json = serde_json::to_string(&report).unwrap();
        assert_eq!(serde_json::from_str::<DoctorReport>(&json).unwrap(), report);
        assert!(!json.contains("private_key"));
        assert!(!json.contains("session"));
        assert!(!json.contains("enrollment"));
    }
}
