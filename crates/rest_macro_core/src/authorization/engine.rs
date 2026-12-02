use actix_web::HttpResponse;
use chrono::{DateTime, Utc};

use crate::{auth::UserContext, errors};

use super::db_ops::{
    create_runtime_assignment_with_audit, delete_runtime_assignment_with_audit,
    list_runtime_assignment_events_for_user, list_runtime_assignments_for_user as list_assignments,
    load_runtime_assignments_for_user, renew_runtime_assignment_with_audit,
    revoke_runtime_assignment_with_audit,
};
use super::types::{
    AuthorizationAction, AuthorizationModel, AuthorizationRuntime,
    AuthorizationRuntimeAccessResult, AuthorizationScopeBinding,
    AuthorizationScopedAssignmentEventRecord, AuthorizationScopedAssignmentRecord,
    AuthorizationSimulationInput, AuthorizationSimulationResult,
};

pub fn parse_runtime_assignment_timestamp(
    field: &str,
    value: &str,
) -> Result<DateTime<Utc>, String> {
    if value.trim().is_empty() {
        return Err(format!("runtime assignment `{field}` cannot be empty"));
    }
    DateTime::parse_from_rfc3339(value)
        .map(|timestamp| timestamp.with_timezone(&Utc))
        .map_err(|error| format!("runtime assignment `{field}` must be RFC3339: {error}"))
}

impl AuthorizationRuntime {
    pub fn new(model: AuthorizationModel, pool: impl Into<crate::db::DbPool>) -> Self {
        Self {
            model,
            pool: pool.into(),
        }
    }

    pub fn model(&self) -> &AuthorizationModel {
        &self.model
    }

    pub fn pool(&self) -> &crate::db::DbPool {
        &self.pool
    }

    pub async fn list_assignments_for_user(
        &self,
        user_id: i64,
    ) -> Result<Vec<AuthorizationScopedAssignmentRecord>, String> {
        list_assignments(&self.pool, user_id).await
    }

    pub async fn list_assignment_events_for_user(
        &self,
        user_id: i64,
    ) -> Result<Vec<AuthorizationScopedAssignmentEventRecord>, String> {
        list_runtime_assignment_events_for_user(&self.pool, user_id).await
    }

    pub async fn create_assignment(
        &self,
        assignment: AuthorizationScopedAssignmentRecord,
    ) -> Result<AuthorizationScopedAssignmentRecord, String> {
        assignment.validate()?;
        self.model
            .validate_scoped_assignments(std::slice::from_ref(&assignment.scoped_assignment()))?;
        create_runtime_assignment_with_audit(&self.pool, assignment.clone()).await?;
        Ok(assignment)
    }

    pub async fn delete_assignment(&self, assignment_id: &str) -> Result<bool, String> {
        self.delete_assignment_with_audit(assignment_id, None, None)
            .await
    }

    pub async fn delete_assignment_with_audit(
        &self,
        assignment_id: &str,
        actor_user_id: Option<i64>,
        reason: Option<String>,
    ) -> Result<bool, String> {
        delete_runtime_assignment_with_audit(&self.pool, assignment_id, actor_user_id, reason).await
    }

    pub async fn revoke_assignment_with_audit(
        &self,
        assignment_id: &str,
        actor_user_id: Option<i64>,
        reason: Option<String>,
    ) -> Result<Option<AuthorizationScopedAssignmentRecord>, String> {
        revoke_runtime_assignment_with_audit(&self.pool, assignment_id, actor_user_id, reason).await
    }

    pub async fn renew_assignment_with_audit(
        &self,
        assignment_id: &str,
        expires_at: &str,
        actor_user_id: Option<i64>,
        reason: Option<String>,
    ) -> Result<Option<AuthorizationScopedAssignmentRecord>, String> {
        renew_runtime_assignment_with_audit(
            &self.pool,
            assignment_id,
            expires_at,
            actor_user_id,
            reason,
        )
        .await
    }

    pub async fn simulate_resource_action_with_user_assignments(
        &self,
        resource_name: Option<&str>,
        mut input: AuthorizationSimulationInput,
    ) -> Result<AuthorizationSimulationResult, String> {
        if let Some(user_id) = input.user_id {
            let mut stored = load_runtime_assignments_for_user(&self.pool, user_id).await?;
            input.scoped_assignments.append(&mut stored);
        }
        self.model
            .simulate_resource_action(resource_name, &input.normalized())
    }

    pub async fn evaluate_runtime_access_for_user(
        &self,
        user_id: i64,
        resource_name: &str,
        action: AuthorizationAction,
        scope: AuthorizationScopeBinding,
    ) -> Result<AuthorizationRuntimeAccessResult, String> {
        let assignments = load_runtime_assignments_for_user(&self.pool, user_id).await?;
        self.model
            .evaluate_runtime_access(resource_name, action, user_id, scope, &assignments)
    }

    pub async fn enforce_runtime_access(
        &self,
        user: &UserContext,
        resource_name: &str,
        action: AuthorizationAction,
        scope: AuthorizationScopeBinding,
    ) -> Result<AuthorizationRuntimeAccessResult, HttpResponse> {
        match self
            .evaluate_runtime_access_for_user(user.id, resource_name, action, scope)
            .await
        {
            Ok(result) if result.allowed => Ok(result),
            Ok(_) => Err(errors::forbidden(
                "runtime_access_denied",
                "Runtime authorization denied",
            )),
            Err(message) => Err(errors::internal_error(message)),
        }
    }
}
