// The crate docs are the README, so docs and README cannot drift apart.
// Engineering contract for work on this crate: CLAUDE.md.
#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

pub mod anchor;
pub mod approval;
mod canonical;
pub mod capability_fingerprint;
pub mod check;
pub mod checkpoint;
#[doc(hidden)] // internals of the binaries, not part of the public API
pub mod cli;
/// Which network destinations a run may contact.
pub mod egress;
pub mod egress_proxy;
/// The error type of this crate.
pub mod error;
pub mod es256;
/// The one way a run reaches models and tools.
pub mod gateway;
#[cfg(all(feature = "host", unix))]
#[doc(hidden)] // internals of the binaries, not part of the public API
pub mod host;
pub mod hybrid;
#[cfg(feature = "ingest")]
#[doc(hidden)] // internals of the binaries, not part of the public API
pub mod ingest;
/// Sandboxes that tasks run in.
pub mod isolation;
pub mod keys;
/// Time-limited permission to use a secret.
pub mod lease;
/// Credits: reserve before work, settle after.
pub mod ledger;
/// The limits of a run, derived from its spec.
pub mod policy;
/// Signed, hash-chained receipts: creating, storing and verifying them.
pub mod receipt;
pub mod resource_id;
#[cfg(feature = "cli")]
#[doc(hidden)] // internals of the binaries, not part of the public API
pub mod sandbox_cli;
pub mod send;
/// Sessions, which group the tasks of one agent.
pub mod session;
/// The agent spec (manifest): parsing, checking and versioning it.
pub mod spec;
/// Tasks, their states and running one in a sandbox.
pub mod task;
#[cfg(feature = "rfc3161")]
pub mod timestamp;
pub mod token_budget;
pub mod verification;

pub use approval::{
    ApprovalGateway, ApprovalRequest, ApprovalState, ApprovalStore, InMemoryApprovals,
};
pub use capability_fingerprint::{
    canonicalize_json_schema, CapabilityApproval, CapabilityApprovalRegistry,
    CapabilityApprovalState, CapabilityChange, CapabilityChangeKind, CapabilityDescriptor,
    CapabilityReconciliation,
};
pub use egress::{
    AllowlistEgress, DeniedEgress, EgressAttemptKind, EgressPolicy, FlagToHuman, LoggingFlagToHuman,
};
pub use egress_proxy::{EgressProxy, DEFAULT_DNS_UPSTREAM, DEFAULT_PROXY_PORT};
pub use error::ReedeError;
pub use es256::InMemoryEs256Signer;
pub use gateway::{
    Gateway, ModelMessage, ModelRequest, ModelResponse, TaskContext, ToolCall, ToolResponse,
    ToolSpec,
};
pub use isolation::{
    create_isolation_backend, GvisorBackend, IsolationBackend, PassthroughBackend, SandboxCommand,
    SandboxId,
};
pub use keys::{KeyDocument, KeySet, KeyStatus, ReceiptKey};
pub use lease::{CredentialLease, InMemoryLeaseManager, LeaseId, LeaseManager};
pub use ledger::{InMemoryLedger, Ledger, ReservationId};
pub use policy::{derive_policy, grant_permits, DerivedPolicy, ResourceGrant};
pub use receipt::verify_receipt_with;
pub use receipt::{
    emit_execution_receipt, emit_execution_receipt_timestamped, encode_fields_injective,
    recompute_content_hash, recompute_content_hash_reede_v1, recompute_content_hash_reede_v2,
    signer_key_id, verify_chain, verify_chain_from_genesis, AuthorizationReceipt, ExecutionReceipt,
    InMemoryReceiptSigner, InMemoryReceiptStore, NoTimestamper, ReceiptSigner, ReceiptStore,
    ReceiptTimestamper, REEDE_V1_FORMAT, REEDE_V2_FORMAT,
};
pub use resource_id::derive_sandbox_id;
pub use send::{
    send_outbound, AuditedSendSeam, InMemorySendRegistry, OutboundChannel, OutboundMessage,
    OutboundSeam, OutboundSend, SendClaim, SendRegistry, TOOL_OUTBOUND_EMAIL,
    TOOL_OUTBOUND_MEDIA_INTAKE, TOOL_OUTBOUND_RESPONDENT_NOTIFY, TOOL_OUTBOUND_SLACK,
    TOOL_OUTBOUND_TEAMS, TOOL_OUTBOUND_TELEGRAM, TOOL_OUTBOUND_THREADS, TOOL_OUTBOUND_WEBHOOK,
    TOOL_OUTBOUND_WHATSAPP,
};
pub use session::{Session, SessionManager, SessionState};
pub use spec::{
    clone_spec, import_spec, parse_manifest_v1, AgentRubric, AgentSpec, GrantSection,
    InMemorySpecStore, RubricDimension, SpecStore,
};
pub use task::{
    execute_isolated_task, BudgetEnvelope, InMemoryTaskStore, Task, TaskState, TaskStore,
};
pub use token_budget::{TokenBudget, TokenBudgetSnapshot, TokenReservation};
