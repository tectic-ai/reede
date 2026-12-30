//! Human approval, enforced when a tool is called.
//!
//! [`ApprovalGateway`] wraps the [`Gateway`] a run uses. A call whose estimated cost is above
//! [`hitl_above_credits`](crate::policy::DerivedPolicy::hitl_above_credits), or whose cost is
//! unknown, does not reach the tool until a person approved exactly that call. The run gets
//! [`ReedeError::ApprovalRequired`] with the id of the request, and makes the same call again once
//! it is approved.
//!
//! An approval covers one call: the same tenant, task, tool and input. It is spent when the call is
//! dispatched, also when the tool then fails, and it runs out if it is not used.
//!
//! The gate holds for calls made through this gateway. Code that can reach the tool some other way
//! is not stopped by it: give the run no other way, for example with the sandbox and its egress
//! proxy. Model calls pass through unchanged; the budget and the token ceiling limit those.
//!
//! ```
//! # use reede::approval::{ApprovalGateway, InMemoryApprovals};
//! # use reede::{Gateway, ReedeError, TaskContext};
//! # use std::sync::Arc;
//! # async fn run(tools: Arc<dyn Gateway>, ctx: TaskContext) -> Result<(), ReedeError> {
//! let approvals = Arc::new(InMemoryApprovals::new());
//! let gateway = ApprovalGateway::new(tools, approvals.clone(), |_ctx, tool, _input| match tool {
//!     "search/web" => Some(1),
//!     _ => None, // unknown cost: always ask
//! });
//!
//! let input = serde_json::json!({"to": "all customers"});
//! if let Err(ReedeError::ApprovalRequired { id, .. }) =
//!     gateway.call_tool(&ctx, "mailer/send", input.clone()).await
//! {
//!     approvals.approve(&ctx.tenant_id, &id, "anna@example.com")?; // what a person does
//! }
//! gateway.call_tool(&ctx, "mailer/send", input).await?;
//! # Ok(())
//! # }
//! ```

use crate::canonical::canonical_json;
use crate::error::ReedeError;
use crate::gateway::{Gateway, ModelRequest, ModelResponse, TaskContext, ToolResponse};
use crate::receipt::encode_fields_injective;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// How long an approval in [`InMemoryApprovals`] can be used, unless set otherwise.
pub const DEFAULT_APPROVAL_TTL: Duration = Duration::from_secs(15 * 60);

/// One tool call that waits for a person. Show them all of it: they approve this exact call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApprovalRequest {
    /// Hash over the tenant, task, tool and input. The same call has the same id.
    pub id: String,
    /// The tenant the run belongs to.
    pub tenant_id: String,
    /// The task that wants to make the call.
    pub task_id: Uuid,
    /// Id of the agent's spec.
    pub agent_spec_id: String,
    /// Qualified name of the tool.
    pub tool: String,
    /// The input the tool would get.
    pub input: Value,
    /// Estimated cost in credits; `None` when it is unknown.
    pub est_credits: Option<u64>,
}

impl ApprovalRequest {
    /// Describe the call `ctx` wants to make.
    pub fn new(ctx: &TaskContext, tool: &str, input: &Value, est_credits: Option<u64>) -> Self {
        let id = hex::encode(Sha256::digest(encode_fields_injective(&[
            "reede-approval-v1",
            &ctx.tenant_id,
            &ctx.task_id.to_string(),
            tool,
            &canonical_json(input),
        ])));
        Self {
            id,
            tenant_id: ctx.tenant_id.clone(),
            task_id: ctx.task_id,
            agent_spec_id: ctx.agent_spec_id.clone(),
            tool: tool.to_string(),
            input: input.clone(),
            est_credits,
        }
    }
}

/// Where a request stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalState {
    /// Nobody has decided yet.
    Pending,
    /// This person approved it.
    Approved {
        /// Who approved it.
        by: String,
    },
    /// This person rejected it.
    Rejected {
        /// Who rejected it.
        by: String,
    },
}

/// Holds requests and the decisions on them. A durable implementation belongs to the host, together
/// with checking who may decide.
#[async_trait]
pub trait ApprovalStore: Send + Sync {
    /// The gate asks this right before every call that needs approval. In one atomic step: record
    /// the request as pending if it is new, or spend its approval if it has one that is still
    /// valid. `Approved` must be returned at most once for each approval, also to concurrent
    /// callers. An error refuses the call.
    async fn take(&self, request: &ApprovalRequest) -> Result<ApprovalState, ReedeError>;
}

enum Entry {
    Pending,
    Approved { by: String, until: Instant },
    Rejected { by: String },
}

/// In-memory reference [`ApprovalStore`]. Requests are lost when the process ends.
pub struct InMemoryApprovals {
    ttl: Duration,
    entries: Mutex<HashMap<(String, String), (ApprovalRequest, Entry)>>,
}

impl Default for InMemoryApprovals {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryApprovals {
    /// An empty store whose approvals last [`DEFAULT_APPROVAL_TTL`].
    pub fn new() -> Self {
        Self::with_ttl(DEFAULT_APPROVAL_TTL)
    }

    /// An empty store whose approvals last `ttl`.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::default(),
        }
    }

    /// The tenant's requests that wait for a decision, in no particular order.
    pub fn pending(&self, tenant_id: &str) -> Vec<ApprovalRequest> {
        self.entries
            .lock()
            .unwrap()
            .values()
            .filter(|(request, entry)| {
                request.tenant_id == tenant_id && matches!(entry, Entry::Pending)
            })
            .map(|(request, _)| request.clone())
            .collect()
    }

    /// Approve one call. Fails when no request of this tenant with this id is pending.
    pub fn approve(&self, tenant_id: &str, id: &str, by: &str) -> Result<(), ReedeError> {
        let until = Instant::now() + self.ttl;
        self.decide(tenant_id, id, by, |by| Entry::Approved { by, until })
    }

    /// Reject one call. The task cannot ask for the same call again.
    pub fn reject(&self, tenant_id: &str, id: &str, by: &str) -> Result<(), ReedeError> {
        self.decide(tenant_id, id, by, |by| Entry::Rejected { by })
    }

    fn decide(
        &self,
        tenant_id: &str,
        id: &str,
        by: &str,
        entry: impl FnOnce(String) -> Entry,
    ) -> Result<(), ReedeError> {
        let refused = |reason: String| Err(ReedeError::SpecValidationFailed { reason });
        if by.trim().is_empty() {
            return refused("a decision needs the person who made it".into());
        }
        let mut entries = self.entries.lock().unwrap();
        match entries.get_mut(&(tenant_id.to_string(), id.to_string())) {
            Some((_, current @ Entry::Pending)) => {
                *current = entry(by.to_string());
                Ok(())
            }
            _ => refused(format!("no pending approval request {id}")),
        }
    }
}

#[async_trait]
impl ApprovalStore for InMemoryApprovals {
    async fn take(&self, request: &ApprovalRequest) -> Result<ApprovalState, ReedeError> {
        let key = (request.tenant_id.clone(), request.id.clone());
        let mut entries = self.entries.lock().unwrap();
        match entries.get(&key).map(|(_, entry)| entry) {
            Some(Entry::Pending) => return Ok(ApprovalState::Pending),
            Some(Entry::Rejected { by }) => {
                return Ok(ApprovalState::Rejected { by: by.clone() });
            }
            Some(Entry::Approved { by, until }) if Instant::now() < *until => {
                let by = by.clone();
                entries.remove(&key);
                return Ok(ApprovalState::Approved { by });
            }
            Some(Entry::Approved { .. }) | None => {}
        }
        entries.insert(key, (request.clone(), Entry::Pending));
        Ok(ApprovalState::Pending)
    }
}

type Estimate = dyn Fn(&TaskContext, &str, &Value) -> Option<u64> + Send + Sync;

/// A [`Gateway`] that lets a costly tool call through only once a person approved it.
/// See the [module documentation](self).
pub struct ApprovalGateway {
    inner: Arc<dyn Gateway>,
    approvals: Arc<dyn ApprovalStore>,
    estimate: Box<Estimate>,
}

impl ApprovalGateway {
    /// Wrap `inner`. `estimate` says what a call will cost, in credits. `None` means unknown and
    /// always asks a person, also when the policy's threshold is off (`<= 0`).
    pub fn new(
        inner: Arc<dyn Gateway>,
        approvals: Arc<dyn ApprovalStore>,
        estimate: impl Fn(&TaskContext, &str, &Value) -> Option<u64> + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner,
            approvals,
            estimate: Box::new(estimate),
        }
    }
}

#[async_trait]
impl Gateway for ApprovalGateway {
    async fn authorize_tool(&self, ctx: &TaskContext, tool: &str) -> Result<(), ReedeError> {
        self.inner.authorize_tool(ctx, tool).await
    }

    async fn call_model(
        &self,
        ctx: &TaskContext,
        req: ModelRequest,
    ) -> Result<ModelResponse, ReedeError> {
        self.inner.call_model(ctx, req).await
    }

    async fn call_tool(
        &self,
        ctx: &TaskContext,
        tool: &str,
        input: Value,
    ) -> Result<ToolResponse, ReedeError> {
        // A call the run may not make at all never reaches a person.
        self.authorize_tool(ctx, tool).await?;
        let est_credits = (self.estimate)(ctx, tool, &input);
        if est_credits.is_none_or(|est| ctx.policy.needs_approval(est)) {
            let request = ApprovalRequest::new(ctx, tool, &input, est_credits);
            match self.approvals.take(&request).await? {
                ApprovalState::Approved { by } => {
                    tracing::info!(approval = %request.id, tool, by, "approved tool call");
                }
                ApprovalState::Pending => {
                    return Err(ReedeError::ApprovalRequired {
                        tool: tool.to_string(),
                        id: request.id,
                    });
                }
                ApprovalState::Rejected { .. } => {
                    return Err(ReedeError::ApprovalRejected {
                        tool: tool.to_string(),
                        id: request.id,
                    });
                }
            }
        }
        self.inner.call_tool(ctx, tool, input).await
    }
}
