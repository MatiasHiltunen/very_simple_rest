use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::db::DbPool;

pub use vsr_runtime::authz::model::{
    AUTHORIZATION_RUNTIME_ASSIGNMENT_EVENT_TABLE, AUTHORIZATION_RUNTIME_ASSIGNMENT_TABLE,
    ActionAuthorization, AuthorizationAction, AuthorizationAssignment,
    AuthorizationAssignmentTrace, AuthorizationCondition, AuthorizationConditionTrace,
    AuthorizationContract, AuthorizationExistsCondition, AuthorizationExistsConditionTrace,
    AuthorizationHybridEnforcementConfig, AuthorizationHybridResource,
    AuthorizationHybridScopeSources, AuthorizationHybridSimulationTrace, AuthorizationHybridSource,
    AuthorizationLiteralValue, AuthorizationManagementApiConfig, AuthorizationMatch,
    AuthorizationModel, AuthorizationOperator, AuthorizationOutcome, AuthorizationPermission,
    AuthorizationRuntimeAccessInput, AuthorizationRuntimeAccessResult, AuthorizationScope,
    AuthorizationScopeBinding, AuthorizationScopedAssignment, AuthorizationScopedAssignmentTarget,
    AuthorizationScopedAssignmentTrace, AuthorizationSimulationInput,
    AuthorizationSimulationResult, AuthorizationTemplate, AuthorizationValueSource,
    DEFAULT_AUTHORIZATION_MANAGEMENT_MOUNT, ResourceAuthorization,
};

use super::db_ops::{
    new_runtime_assignment_event_id, new_runtime_assignment_id, runtime_assignment_timestamp_now,
};
use super::engine::parse_runtime_assignment_timestamp;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScopedAssignmentRecord {
    pub id: String,
    pub user_id: i64,
    pub target: AuthorizationScopedAssignmentTarget,
    pub scope: AuthorizationScopeBinding,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_user_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationScopedAssignmentEventKind {
    Created,
    Revoked,
    Renewed,
    Deleted,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScopedAssignmentEventRecord {
    pub id: String,
    pub assignment_id: String,
    pub user_id: i64,
    pub event: AuthorizationScopedAssignmentEventKind,
    pub occurred_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_user_id: Option<i64>,
    pub target: AuthorizationScopedAssignmentTarget,
    pub scope: AuthorizationScopeBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScopedAssignmentCreateInput {
    pub user_id: i64,
    pub target: AuthorizationScopedAssignmentTarget,
    pub scope: AuthorizationScopeBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScopedAssignmentRevokeInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScopedAssignmentRenewInput {
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScopedAssignmentListQuery {
    pub user_id: i64,
}

#[derive(Clone)]
pub struct AuthorizationRuntime {
    pub(super) model: AuthorizationModel,
    pub(super) pool: DbPool,
}

impl AuthorizationScopedAssignmentRecord {
    pub fn new(
        user_id: i64,
        target: AuthorizationScopedAssignmentTarget,
        scope: AuthorizationScopeBinding,
    ) -> Self {
        Self {
            id: new_runtime_assignment_id(),
            user_id,
            target,
            scope,
            created_at: runtime_assignment_timestamp_now(),
            created_by_user_id: None,
            expires_at: None,
        }
    }

    pub fn with_created_by_user_id(mut self, created_by_user_id: i64) -> Self {
        self.created_by_user_id = Some(created_by_user_id);
        self
    }

    pub fn with_expires_at(mut self, expires_at: Option<String>) -> Self {
        self.expires_at = expires_at;
        self
    }

    pub fn validate(&self) -> Result<(), String> {
        let created_at = parse_runtime_assignment_timestamp("created_at", &self.created_at)?;
        if let Some(expires_at) = &self.expires_at {
            let expires_at = parse_runtime_assignment_timestamp("expires_at", expires_at)?;
            if expires_at <= created_at {
                return Err(
                    "runtime assignment `expires_at` must be later than `created_at`".to_owned(),
                );
            }
        }
        Ok(())
    }

    pub fn is_active_at(&self, timestamp: &DateTime<Utc>) -> Result<bool, String> {
        match self.expires_at.as_deref() {
            Some(expires_at) => {
                Ok(parse_runtime_assignment_timestamp("expires_at", expires_at)? > *timestamp)
            }
            None => Ok(true),
        }
    }

    pub fn scoped_assignment(&self) -> AuthorizationScopedAssignment {
        AuthorizationScopedAssignment {
            id: self.id.clone(),
            target: self.target.clone(),
            scope: self.scope.clone(),
        }
    }

    pub fn event(
        &self,
        event: AuthorizationScopedAssignmentEventKind,
        actor_user_id: Option<i64>,
        reason: Option<String>,
    ) -> AuthorizationScopedAssignmentEventRecord {
        AuthorizationScopedAssignmentEventRecord {
            id: new_runtime_assignment_event_id(),
            assignment_id: self.id.clone(),
            user_id: self.user_id,
            event,
            occurred_at: runtime_assignment_timestamp_now(),
            actor_user_id,
            target: self.target.clone(),
            scope: self.scope.clone(),
            expires_at: self.expires_at.clone(),
            reason,
        }
    }
}

impl AuthorizationScopedAssignmentCreateInput {
    pub fn into_record(
        self,
        created_by_user_id: Option<i64>,
    ) -> Result<AuthorizationScopedAssignmentRecord, String> {
        let mut record =
            AuthorizationScopedAssignmentRecord::new(self.user_id, self.target, self.scope)
                .with_expires_at(self.expires_at);
        if let Some(created_by_user_id) = created_by_user_id {
            record = record.with_created_by_user_id(created_by_user_id);
        }
        record.validate()?;
        Ok(record)
    }
}
