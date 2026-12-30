use crate::error::ReedeError;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// State of a session.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SessionState {
    /// In use.
    Active,
    /// Paused.
    Suspended,
    /// Ended.
    Terminated,
}

/// A group of tasks run by one agent for one tenant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[non_exhaustive]
pub struct Session {
    /// Id of the session.
    pub id: Uuid,
    /// Id of the agent's spec.
    pub agent_spec_id: String,
    /// The tenant it belongs to.
    pub tenant_id: String,
    /// Current state.
    pub state: SessionState,
    /// Ids of its tasks.
    pub tasks: Vec<Uuid>,
    /// When it was created.
    pub created_at: DateTime<Utc>,
    /// When it last changed.
    pub updated_at: DateTime<Utc>,
}

impl Session {
    /// A new active session without tasks.
    pub fn new(agent_spec_id: impl Into<String>, tenant_id: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            agent_spec_id: agent_spec_id.into(),
            tenant_id: tenant_id.into(),
            state: SessionState::Active,
            tasks: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }
}

/// Creates sessions and changes their state.
#[async_trait]
pub trait SessionManager: Send + Sync {
    /// Create a session.
    async fn create_session(
        &self,
        agent_spec_id: &str,
        tenant_id: &str,
    ) -> Result<Session, ReedeError>;
    /// Look up a session.
    async fn get_session(&self, session_id: Uuid) -> Result<Session, ReedeError>;
    /// Pause a session.
    async fn suspend_session(&self, session_id: Uuid) -> Result<(), ReedeError>;
    /// End a session.
    async fn terminate_session(&self, session_id: Uuid) -> Result<(), ReedeError>;
}
