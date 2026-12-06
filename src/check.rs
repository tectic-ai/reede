//! Pre-call check: may this agent make this tool or model call? A pure function of the policy,
//! the request and the spend so far; no I/O, no clock. `reede serve` answers
//! `POST /api/v1/reede/check` with it from a local policy file, and a host (tectic-core) answers
//! the same API with it from its own tenant policy, so both give the same decision for the same
//! inputs. The policy is the one `derive_policy` produces ([`DerivedPolicy`]): grants, egress
//! allowlist and the approval threshold; the credit budget travels beside it as [`Budget`].
//!
//! Order, first failure wins: grant (tool: the name; model: `model/<name>`), then egress when a
//! `target_host` is given, then budget, then the approval threshold. Everything is deny by
//! default: no grants, no allowlist entries or no budget room is a `deny`, and a request that
//! names no host is not checked against egress (the guard cannot judge what it was not told).
//!
//! `args_digest` is opaque: it is recorded in the decision record, never interpreted.

use crate::egress::{AllowlistEgress, EgressPolicy};
use crate::policy::{grant_permits, DerivedPolicy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckKind {
    Tool,
    Model,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckRequest {
    pub kind: CheckKind,
    pub name: String,
    #[serde(default)]
    pub target_host: Option<String>,
    #[serde(default)]
    pub args_digest: Option<String>,
    #[serde(default)]
    pub est_credits: Option<u64>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub span_id: Option<String>,
}

impl CheckRequest {
    /// Bounds on what a caller may send (these strings end up in receipts and logs).
    pub fn validate(&self) -> Result<(), String> {
        let ok = |s: &str, max: usize| {
            !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
        };
        if !ok(&self.name, 256) {
            return Err("name must be 1-256 printable characters".into());
        }
        let opt = |v: &Option<String>, max: usize, what: &str| match v {
            Some(s) if !ok(s, max) => Err(format!("{what} must be 1-{max} printable characters")),
            _ => Ok(()),
        };
        opt(&self.target_host, 253, "target_host")?;
        opt(&self.args_digest, 128, "args_digest")?;
        opt(&self.trace_id, 64, "trace_id")?;
        opt(&self.span_id, 64, "span_id")
    }

    /// The `resource` the grant list is matched against.
    pub fn resource(&self) -> String {
        match self.kind {
            CheckKind::Tool => self.name.clone(),
            CheckKind::Model => format!("model/{}", self.name),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    NeedsApproval,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub decision: Decision,
    pub reason: Option<String>,
}

/// Credits: the ceiling (`None` = no ceiling) and what is already spent against it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Budget {
    pub ceiling_credits: Option<u64>,
    pub spent_credits: u64,
}

fn outcome(decision: Decision, reason: impl Into<String>) -> Outcome {
    Outcome {
        decision,
        reason: Some(reason.into()),
    }
}

/// The decision. `policy.hitl_above_credits <= 0` disables the approval threshold.
pub fn decide(policy: &DerivedPolicy, budget: &Budget, req: &CheckRequest) -> Outcome {
    let resource = req.resource();
    if !grant_permits(&policy.resource_grants, &resource, "invoke") {
        return outcome(Decision::Deny, format!("no grant for {resource}"));
    }
    if let Some(host) = req.target_host.as_deref() {
        if !AllowlistEgress::from_policy(policy).is_allowed(host) {
            return outcome(
                Decision::Deny,
                format!("host not on the egress allowlist: {host}"),
            );
        }
    }
    let est = req.est_credits.unwrap_or(0);
    if let Some(ceiling) = budget.ceiling_credits {
        if budget.spent_credits.saturating_add(est) > ceiling {
            return outcome(
                Decision::Deny,
                format!(
                    "budget: {} spent of {ceiling}, this call ~{est}",
                    budget.spent_credits
                ),
            );
        }
    }
    if policy.hitl_above_credits > 0 && i128::from(est) > i128::from(policy.hitl_above_credits) {
        return outcome(
            Decision::NeedsApproval,
            format!(
                "estimate {est} is above the approval threshold {}",
                policy.hitl_above_credits
            ),
        );
    }
    Outcome {
        decision: Decision::Allow,
        reason: None,
    }
}

/// `chain tenant`-scoped subject of a decision's receipt.
pub fn subject_id(tenant: &str, id: &str) -> String {
    format!("check:{tenant}/{id}")
}

/// The stored value of one decision; the receipt summary is computed over exactly this.
pub fn record(id: &str, req: &CheckRequest, out: &Outcome, approval_id: Option<&str>) -> Value {
    json!({
        "schema": "reede-check-v1",
        "id": id,
        "request": req,
        "decision": out.decision,
        "reason": out.reason,
        "approval_id": approval_id,
    })
}

/// Receipt `payload_summary` of a [`record`]: the same canonical hash `reede serve` uses for spans.
#[cfg(feature = "ingest")]
pub fn summary(record: &Value) -> String {
    crate::ingest::span_summary(record)
}

/// `reede serve --policy` file: a [`DerivedPolicy`] (grants, egress, approval threshold) plus the
/// credit budget. Unknown keys are refused: a typo in a policy file must not silently loosen it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPolicy {
    #[serde(default)]
    pub budget_credits: Option<u64>,
    #[serde(default)]
    pub hitl_above_credits: i64,
    #[serde(default)]
    pub egress_allowlist: Vec<String>,
    #[serde(default)]
    pub resource_grants: Vec<crate::policy::ResourceGrant>,
}

impl LocalPolicy {
    pub fn from_toml(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| format!("policy file: {e}"))
    }

    pub fn derived(&self) -> DerivedPolicy {
        DerivedPolicy {
            hitl_above_credits: self.hitl_above_credits,
            egress_allowlist: self.egress_allowlist.clone(),
            resource_grants: self.resource_grants.clone(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::ResourceGrant;

    fn policy() -> DerivedPolicy {
        DerivedPolicy {
            hitl_above_credits: 100,
            egress_allowlist: vec!["api.example.com".into()],
            resource_grants: vec![
                ResourceGrant::new("search/*", vec!["invoke".into()]),
                ResourceGrant::new("model/m1", vec!["invoke".into()]),
            ],
            ..Default::default()
        }
    }

    fn req(kind: CheckKind, name: &str, host: Option<&str>, est: Option<u64>) -> CheckRequest {
        CheckRequest {
            kind,
            name: name.into(),
            target_host: host.map(Into::into),
            args_digest: None,
            est_credits: est,
            trace_id: None,
            span_id: None,
        }
    }

    fn b(ceiling: Option<u64>, spent: u64) -> Budget {
        Budget {
            ceiling_credits: ceiling,
            spent_credits: spent,
        }
    }

    #[test]
    fn allows_a_granted_call_to_an_allowed_host_within_budget() {
        let o = decide(
            &policy(),
            &b(Some(500), 10),
            &req(
                CheckKind::Tool,
                "search/web",
                Some("api.example.com"),
                Some(5),
            ),
        );
        assert_eq!(
            o,
            Outcome {
                decision: Decision::Allow,
                reason: None
            }
        );
        let o = decide(
            &policy(),
            &b(None, 0),
            &req(CheckKind::Model, "m1", None, None),
        );
        assert_eq!(o.decision, Decision::Allow);
    }

    #[test]
    fn denies_without_a_grant_model_and_tool_alike() {
        let o = decide(
            &policy(),
            &b(None, 0),
            &req(CheckKind::Tool, "shell/exec", None, None),
        );
        assert_eq!(
            (o.decision, o.reason.as_deref()),
            (Decision::Deny, Some("no grant for shell/exec"))
        );
        let o = decide(
            &policy(),
            &b(None, 0),
            &req(CheckKind::Model, "m2", None, None),
        );
        assert_eq!(o.reason.as_deref(), Some("no grant for model/m2"));
        // a tool named like a model id does not borrow the model grant
        let o = decide(
            &policy(),
            &b(None, 0),
            &req(CheckKind::Tool, "model/m1", None, None),
        );
        assert_eq!(
            o.decision,
            Decision::Allow,
            "model/m1 as a tool name is the same resource string"
        );
        let o = decide(
            &DerivedPolicy::default(),
            &b(None, 0),
            &req(CheckKind::Tool, "search/web", None, None),
        );
        assert_eq!(o.decision, Decision::Deny, "empty policy denies everything");
    }

    #[test]
    fn denies_a_host_off_the_allowlist_and_blocked_hosts() {
        for host in [
            "evil.example.org",
            "127.0.0.1",
            "169.254.169.254",
            "localhost",
        ] {
            let o = decide(
                &policy(),
                &b(None, 0),
                &req(CheckKind::Tool, "search/web", Some(host), None),
            );
            assert_eq!(o.decision, Decision::Deny, "{host}");
        }
        let mut p = policy();
        p.egress_allowlist.clear();
        let o = decide(
            &p,
            &b(None, 0),
            &req(CheckKind::Tool, "search/web", Some("api.example.com"), None),
        );
        assert_eq!(
            o.decision,
            Decision::Deny,
            "empty allowlist denies any named host"
        );
    }

    #[test]
    fn denies_over_budget_and_counts_the_estimate() {
        let r = req(CheckKind::Tool, "search/web", None, Some(20));
        assert_eq!(
            decide(&policy(), &b(Some(100), 80), &r).decision,
            Decision::Allow
        );
        let o = decide(&policy(), &b(Some(100), 81), &r);
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.reason.unwrap().starts_with("budget:"));
        assert_eq!(
            decide(
                &policy(),
                &b(Some(0), 0),
                &req(CheckKind::Tool, "search/web", None, None)
            )
            .decision,
            Decision::Allow
        );
    }

    #[test]
    fn needs_approval_above_the_threshold_only() {
        let at = req(CheckKind::Tool, "search/web", None, Some(100));
        let above = req(CheckKind::Tool, "search/web", None, Some(101));
        assert_eq!(
            decide(&policy(), &b(None, 0), &at).decision,
            Decision::Allow
        );
        assert_eq!(
            decide(&policy(), &b(None, 0), &above).decision,
            Decision::NeedsApproval
        );
        // deny wins over needs_approval
        assert_eq!(
            decide(&policy(), &b(Some(50), 0), &above).decision,
            Decision::Deny
        );
        let mut p = policy();
        p.hitl_above_credits = 0;
        assert_eq!(
            decide(&p, &b(None, 0), &above).decision,
            Decision::Allow,
            "<= 0 disables it"
        );
    }

    #[test]
    fn validate_bounds_inputs_and_local_policy_refuses_unknown_keys() {
        let mut r = req(CheckKind::Tool, "x", None, None);
        assert!(r.validate().is_ok());
        r.name = String::new();
        assert!(r.validate().is_err());
        r.name = "x\n".into();
        assert!(r.validate().is_err());
        r.name = "x".into();
        r.target_host = Some("h".repeat(254));
        assert!(r.validate().is_err());
        assert!(LocalPolicy::from_toml("budget_credit = 5").is_err());
        let p = LocalPolicy::from_toml(
            "budget_credits = 5\n[[resource_grants]]\nresource = \"a\"\nactions = [\"invoke\"]",
        )
        .unwrap();
        assert_eq!((p.budget_credits, p.resource_grants.len()), (Some(5), 1));
    }
}
