//! Human approval at the tool call: nothing above the threshold reaches the tool without exactly
//! one person's decision for exactly that call.
use async_trait::async_trait;
use reede::approval::{ApprovalGateway, InMemoryApprovals};
use reede::receipt::{InMemoryReceiptSigner, InMemoryReceiptStore, ReceiptStore};
use reede::{
    send_outbound, DerivedPolicy, Gateway, InMemorySendRegistry, ModelRequest, ModelResponse,
    OutboundChannel, OutboundMessage, ReedeError, ResourceGrant, TaskContext, ToolResponse,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Counts what reaches the tools, and fails there when told to.
#[derive(Default)]
struct Tools {
    calls: AtomicUsize,
    fail: bool,
}

#[async_trait]
impl Gateway for Tools {
    async fn call_model(
        &self,
        _: &TaskContext,
        req: ModelRequest,
    ) -> Result<ModelResponse, ReedeError> {
        Ok(ModelResponse::new("hi", req.model))
    }

    async fn call_tool(
        &self,
        _: &TaskContext,
        _: &str,
        input: Value,
    ) -> Result<ToolResponse, ReedeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(ReedeError::GatewayError {
                reason: "down".into(),
            });
        }
        Ok(ToolResponse::new(input))
    }
}

struct Setup {
    tools: Arc<Tools>,
    approvals: Arc<InMemoryApprovals>,
    gateway: ApprovalGateway,
}

/// A threshold of 10 credits; the input's `cost` is the estimate, and without one it is unknown.
fn setup(tools: Tools, ttl: Duration) -> Setup {
    let tools = Arc::new(tools);
    let approvals = Arc::new(InMemoryApprovals::with_ttl(ttl));
    let gateway = ApprovalGateway::new(tools.clone(), approvals.clone(), |_, _, input| {
        input["cost"].as_u64()
    });
    Setup {
        tools,
        approvals,
        gateway,
    }
}

fn hour() -> Duration {
    Duration::from_secs(3600)
}

fn ctx(tenant: &str) -> TaskContext {
    let policy = DerivedPolicy::default()
        .with_hitl_above_credits(10)
        .with_egress_allowlist(vec!["mail.example.com".into()])
        .with_resource_grants(vec![ResourceGrant::new("*", vec!["invoke".into()])]);
    TaskContext::new(Uuid::new_v4(), tenant, "agent", policy)
}

fn required(result: Result<ToolResponse, ReedeError>) -> String {
    match result {
        Err(ReedeError::ApprovalRequired { id, .. }) => id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    }
}

impl Setup {
    fn calls(&self) -> usize {
        self.tools.calls.load(Ordering::SeqCst)
    }
    async fn call(&self, ctx: &TaskContext, input: Value) -> Result<ToolResponse, ReedeError> {
        self.gateway.call_tool(ctx, "shop/buy", input).await
    }
}

#[tokio::test]
async fn only_calls_above_the_threshold_or_of_unknown_cost_wait() {
    let s = setup(Tools::default(), hour());
    let ctx = ctx("acme");
    s.call(&ctx, json!({"cost": 10})).await.unwrap();
    assert_eq!(s.calls(), 1);
    required(s.call(&ctx, json!({"cost": 11})).await);
    required(s.call(&ctx, json!({"item": "unknown cost"})).await);
    assert_eq!(s.calls(), 1);
    assert_eq!(s.approvals.pending("acme").len(), 2);

    let mut off = ctx.clone();
    off.policy.hitl_above_credits = 0;
    s.call(&off, json!({"cost": 1000})).await.unwrap();
    required(s.call(&off, json!({"item": "still unknown"})).await);
    let model = ModelRequest::new("m", vec![]);
    s.gateway.call_model(&ctx, model).await.unwrap();
}

#[tokio::test]
async fn an_approval_lets_exactly_that_call_through_once() {
    let s = setup(Tools::default(), hour());
    let ctx = ctx("acme");
    let input = json!({"cost": 50, "item": "desk"});
    let id = required(s.call(&ctx, input.clone()).await);
    assert_eq!(
        id,
        required(s.call(&ctx, input.clone()).await),
        "one request"
    );

    let shown = s.approvals.pending("acme");
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].input, input);
    assert_eq!(shown[0].est_credits, Some(50));
    s.approvals.approve("acme", &id, "anna").unwrap();

    // Another input, tool or task does not ride on it.
    required(s.call(&ctx, json!({"cost": 50, "item": "yacht"})).await);
    required(s.gateway.call_tool(&ctx, "shop/sell", input.clone()).await);
    let mut other_task = ctx.clone();
    other_task.task_id = Uuid::new_v4();
    required(s.call(&other_task, input.clone()).await);
    assert_eq!(s.calls(), 0);

    s.call(&ctx, input.clone()).await.unwrap();
    assert_eq!(s.calls(), 1);
    required(s.call(&ctx, input).await);
    assert_eq!(s.calls(), 1);
}

#[tokio::test]
async fn an_approval_is_spent_even_when_the_tool_fails() {
    let s = setup(
        Tools {
            fail: true,
            ..Default::default()
        },
        hour(),
    );
    let ctx = ctx("acme");
    let input = json!({"cost": 50});
    let id = required(s.call(&ctx, input.clone()).await);
    s.approvals.approve("acme", &id, "anna").unwrap();
    assert!(matches!(
        s.call(&ctx, input.clone()).await,
        Err(ReedeError::GatewayError { .. })
    ));
    required(s.call(&ctx, input).await);
    assert_eq!(s.calls(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_cannot_share_one_approval() {
    let s = Arc::new(setup(Tools::default(), hour()));
    let ctx = ctx("acme");
    let input = json!({"cost": 50});
    let id = required(s.call(&ctx, input.clone()).await);
    s.approvals.approve("acme", &id, "anna").unwrap();
    let calls: Vec<_> = (0..32)
        .map(|_| {
            let (s, ctx, input) = (s.clone(), ctx.clone(), input.clone());
            tokio::spawn(async move { s.call(&ctx, input).await.is_ok() })
        })
        .collect();
    let mut passed = 0;
    for call in calls {
        passed += usize::from(call.await.unwrap());
    }
    assert_eq!((passed, s.calls()), (1, 1));
}

#[tokio::test]
async fn a_rejected_or_expired_call_does_not_go_through() {
    let s = setup(Tools::default(), hour());
    let run = ctx("acme");
    let input = json!({"cost": 50});
    let id = required(s.call(&run, input.clone()).await);
    s.approvals.reject("acme", &id, "anna").unwrap();
    for _ in 0..2 {
        assert!(matches!(
            s.call(&run, input.clone()).await,
            Err(ReedeError::ApprovalRejected { .. })
        ));
    }
    assert!(s.approvals.approve("acme", &id, "bert").is_err());

    let s = setup(Tools::default(), Duration::ZERO);
    let id = required(s.call(&run, input.clone()).await);
    s.approvals.approve("acme", &id, "anna").unwrap();
    assert_eq!(id, required(s.call(&run, input).await), "asks again");
    assert_eq!(s.calls(), 0);
}

#[tokio::test]
async fn decisions_need_a_person_and_the_right_tenant() {
    let s = setup(Tools::default(), hour());
    let id = required(s.call(&ctx("acme"), json!({"cost": 50})).await);
    assert!(s.approvals.pending("other").is_empty());
    assert!(s.approvals.approve("other", &id, "eve").is_err());
    assert!(s.approvals.approve("acme", &id, " ").is_err());
    assert!(s.approvals.approve("acme", "unknown", "anna").is_err());
    assert_eq!(s.approvals.pending("acme").len(), 1);
}

#[tokio::test]
async fn a_call_without_a_grant_never_reaches_a_person() {
    let s = setup(Tools::default(), hour());
    let mut ctx = ctx("acme");
    ctx.policy.resource_grants.clear();
    assert!(matches!(
        s.call(&ctx, json!({"cost": 50})).await,
        Err(ReedeError::GrantDenied { .. })
    ));
    assert!(s.approvals.pending("acme").is_empty());
}

/// A send that waits for approval was never sent, so it must stay possible.
#[tokio::test]
async fn an_outbound_send_can_be_repeated_after_approval() {
    let s = setup(Tools::default(), hour());
    let ctx = ctx("acme");
    let signer = InMemoryReceiptSigner::generate_random();
    let (receipts, registry) = (InMemoryReceiptStore::new(), InMemorySendRegistry::default());
    let send = || {
        let message = OutboundMessage {
            channel: OutboundChannel::Email,
            destination: "mail.example.com".into(),
            recipient: "customer@example.com".into(),
            summary: "offer".into(),
            idempotency_key: "offer-1".into(),
            payload: json!({}),
        };
        send_outbound(&s.gateway, &ctx, &signer, &receipts, &registry, message)
    };
    let Err(ReedeError::ApprovalRequired { id, .. }) = send().await else {
        panic!("the send must wait");
    };
    assert_eq!(receipts.latest_sequence("acme").await.unwrap(), 0);
    s.approvals.approve("acme", &id, "anna").unwrap();
    assert!(!send().await.unwrap().deduplicated);
    assert!(send().await.unwrap().deduplicated, "no second approval");
    assert_eq!(s.calls(), 1);
}
