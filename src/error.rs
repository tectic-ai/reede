use thiserror::Error;

/// Everything that can go wrong in this crate. New variants may be added in a minor release.
#[non_exhaustive]
#[derive(Error, Debug, PartialEq, Eq, Clone)]
pub enum ReedeError {
    /// The task or tenant has no credits left for this.
    #[error("Budget exhausted: spent {spent_eur} EUR exceeds ceiling {ceiling_eur} EUR")]
    BudgetExhausted {
        /// Amount asked for or spent, in euros.
        spent_eur: String,
        /// Amount available, in euros.
        ceiling_eur: String,
    },

    /// The task's token ceiling leaves no room for the call.
    #[error(
        "Token budget exhausted: consumed/reserved {consumed_tokens} tokens exceeds ceiling {limit_tokens} (requested {requested_tokens})"
    )]
    TokenBudgetExhausted {
        /// Tokens used or set aside.
        consumed_tokens: u64,
        /// The ceiling.
        limit_tokens: u64,
        /// Tokens the call asked for.
        requested_tokens: u64,
    },

    /// The run may not contact this destination.
    #[error("Egress denied: destination '{destination}' is not on the allowlist")]
    EgressDenied {
        /// The refused destination.
        destination: String,
    },

    /// The credential lease was revoked.
    #[error("Lease revoked for secret '{secret_ref}' on task {task_id}")]
    LeaseRevoked {
        /// The task.
        task_id: String,
        /// Reference to the secret.
        secret_ref: String,
    },

    /// The credential lease is unknown or no longer valid.
    #[error("Lease expired for secret '{secret_ref}' on task {task_id}")]
    LeaseExpired {
        /// The task.
        task_id: String,
        /// Reference to the secret.
        secret_ref: String,
    },

    /// A receipt could not be signed.
    #[error("Receipt signing failed: {reason}")]
    ReceiptSigningFailed {
        /// What went wrong.
        reason: String,
    },

    /// The receipt does not continue the chain, usually because another writer was first.
    #[error("Receipt chain head conflict: {reason}")]
    ReceiptHeadConflict {
        /// What went wrong.
        reason: String,
    },

    /// A receipt or chain is not authentic, or breaks a rule of the verifier.
    #[error("Receipt verification failed: {reason}")]
    ReceiptVerificationFailed {
        /// What went wrong.
        reason: String,
    },

    /// A task may not move between these states.
    #[error("Task state violation: illegal transition from {from} to {to}")]
    TaskStateViolation {
        /// Current state.
        from: String,
        /// State asked for.
        to: String,
    },

    /// A spec, or another input that is checked like one, is invalid.
    #[error("Spec validation failed: {reason}")]
    SpecValidationFailed {
        /// What went wrong.
        reason: String,
    },

    /// No gateway can take the call.
    #[error("Gateway unavailable: {reason}")]
    GatewayUnavailable {
        /// What went wrong.
        reason: String,
    },

    /// The ledger refused an operation.
    #[error("Ledger operation failed: {reason}")]
    LedgerFailed {
        /// What went wrong.
        reason: String,
    },

    /// A task could not be stopped.
    #[error("Termination failed: {reason}")]
    TerminationFailed {
        /// What went wrong.
        reason: String,
    },

    /// A sandbox could not be created, used or destroyed.
    #[error("Isolation sandbox failed: {reason}")]
    IsolationFailed {
        /// What went wrong.
        reason: String,
    },

    /// No task has this id.
    #[error("Task not found: {id}")]
    TaskNotFound {
        /// The id that was looked up.
        id: String,
    },

    /// A model or tool call failed.
    #[error("Gateway error: {reason}")]
    GatewayError {
        /// What went wrong.
        reason: String,
    },

    /// The run holds no grant for this.
    #[error("Grant denied: resource '{resource}' action '{action}' is not in this run's resource grant set")]
    GrantDenied {
        /// What was asked for.
        resource: String,
        /// What should be done with it.
        action: String,
    },

    /// The call waits for a person's approval. It did not reach the tool. Make the same call again
    /// once it is approved.
    #[error("Tool '{tool}' needs a person's approval (request {id})")]
    ApprovalRequired {
        /// Qualified name of the tool.
        tool: String,
        /// Id of the approval request.
        id: String,
    },

    /// A person rejected the call. It did not reach the tool.
    #[error("Tool '{tool}' was rejected (request {id})")]
    ApprovalRejected {
        /// Qualified name of the tool.
        tool: String,
        /// Id of the approval request.
        id: String,
    },

    /// The capability is not approved.
    #[error("Capability '{capability}' requires explicit re-approval before it can be called")]
    CapabilityApprovalRequired {
        /// Name of the capability.
        capability: String,
    },

    /// The capability changed since it was approved.
    #[error("Capability '{capability}' fingerprint does not match the approved surface")]
    CapabilityFingerprintMismatch {
        /// Name of the capability.
        capability: String,
    },

    /// Another worker is sending this message.
    #[error("Outbound send '{key}' is already pending")]
    OutboundPending {
        /// De-duplication key of the message.
        key: String,
    },

    /// An earlier attempt may have reached the recipient, so it is not repeated.
    #[error("Outbound send '{key}' has an unknown side effect; refusing to redispatch")]
    OutboundSideEffectUnknown {
        /// De-duplication key of the message.
        key: String,
    },
}
