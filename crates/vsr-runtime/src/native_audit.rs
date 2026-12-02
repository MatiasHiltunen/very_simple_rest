//! Native audit events and atomic write transaction orchestration.

use std::future::Future;

use serde_json::Value;

use crate::{
    audit::write::{AuditInsert, plan_audit_insert},
    model::{LifecycleHookAction, LifecycleHookConditionValue, ResourceLifecycleHookSpec},
    native_insert::{InsertExecutor, execute_insert},
    native_mutation::{MutationAction, MutationStatement},
    native_resource::{RuntimeBoundValue, RuntimeResource},
    native_write::PreparedCreate,
};

/// Principal fields recorded with a native audit event.
#[derive(Clone, Copy)]
pub struct AuditActor<'a> {
    /// Numeric user ID; zero represents an anonymous caller.
    pub user_id: i64,
    /// Role names recorded as a JSON array.
    pub roles: &'a [String],
}

/// Database operations within one native audit transaction.
///
/// Dropping an unfinished transaction must discard or roll back its writes.
pub trait AuditTransaction: InsertExecutor {
    /// Load the row snapshot using native response field names.
    fn snapshot(
        &self,
        resource: &RuntimeResource,
        record_id: i64,
    ) -> impl Future<Output = Result<Option<Value>, String>> + Send;

    /// Load the row snapshot keyed by internal field names, including hidden fields.
    fn internal_snapshot(
        &self,
        resource: &RuntimeResource,
        record_id: i64,
    ) -> impl Future<Output = Result<Option<Value>, String>> + Send {
        self.snapshot(resource, record_id)
    }

    /// Bind and execute a resource mutation or audit insert in this transaction.
    fn execute(
        &self,
        statement: &MutationStatement,
    ) -> impl Future<Output = Result<u64, String>> + Send;

    /// Commit the resource write and audit event together.
    fn commit(self) -> impl Future<Output = Result<(), String>> + Send;

    /// Discard an unsuccessful or unmatched attempt.
    fn rollback(self) -> impl Future<Output = Result<(), String>> + Send;
}

/// Starts native audit transactions without selecting a database driver.
pub trait AuditDatabase: Send + Sync {
    /// Driver adapter for the transaction's operations.
    type Transaction: AuditTransaction;

    /// Begin a fresh transaction for one write attempt.
    fn begin(&self) -> impl Future<Output = Result<Self::Transaction, String>> + Send;
}

/// One audited update/delete attempt and its request context.
pub struct AuditedMutation<'a> {
    /// Resource being changed.
    pub resource: &'a RuntimeResource,
    /// Caller recorded with the event.
    pub actor: AuditActor<'a>,
    /// CRUD or custom-action event kind.
    pub event_kind: &'a str,
    /// Existing row ID.
    pub record_id: i64,
    /// Determines which snapshots the event needs.
    pub action: MutationAction,
    /// Direct-policy or already-authorized hybrid statement.
    pub statement: &'a MutationStatement,
}

/// One transactional update/delete attempt with optional audit event and lifecycle hooks.
pub struct TransactionalMutation<'a> {
    /// Resource being changed.
    pub resource: &'a RuntimeResource,
    /// Caller recorded with the event, when audited.
    pub actor: AuditActor<'a>,
    /// Optional CRUD or custom-action audit event kind.
    pub event_kind: Option<&'a str>,
    /// Existing row ID.
    pub record_id: i64,
    /// Determines which snapshots and lifecycle hooks apply.
    pub action: MutationAction,
    /// Direct-policy or already-authorized hybrid statement.
    pub statement: &'a MutationStatement,
}

/// Insert a row, reload its snapshot, and commit its audit event atomically.
pub async fn execute_audited_insert(
    resource: &RuntimeResource,
    prepared: &PreparedCreate,
    actor: &AuditActor<'_>,
    event_kind: &str,
    database: &impl AuditDatabase,
) -> Result<i64, String> {
    execute_transactional_insert(resource, prepared, actor, Some(event_kind), database).await
}

/// Insert a row, run any `on_create` lifecycle hooks, and optionally record an audit event atomically.
pub async fn execute_transactional_insert(
    resource: &RuntimeResource,
    prepared: &PreparedCreate,
    actor: &AuditActor<'_>,
    event_kind: Option<&str>,
    database: &impl AuditDatabase,
) -> Result<i64, String> {
    let tx = database.begin().await?;
    let result = async {
        let id = execute_insert(resource, prepared, &tx)
            .await?
            .ok_or_else(|| "created row id was not returned".to_owned())?;
        if !resource.on_create.is_empty() {
            let internal_after = tx
                .internal_snapshot(resource, id)
                .await?
                .ok_or_else(|| "created row could not be reloaded for lifecycle hooks".to_owned())?;
            for statement in
                build_lifecycle_hook_statements(resource, &resource.on_create, &internal_after)
            {
                tx.execute(&statement).await?;
            }
        }
        if let Some(event_kind) = event_kind {
            let after = tx
                .snapshot(resource, id)
                .await?
                .ok_or_else(|| "created row could not be reloaded for audit".to_owned())?;
            append_event(&tx, resource, actor, event_kind, id, None, Some(&after)).await?;
        }
        Ok(Some(id))
    }
    .await;
    finish_transaction(tx, result)
        .await?
        .ok_or_else(|| "created row id was not returned".to_owned())
}

/// Execute one write attempt with snapshots and an atomic audit event.
///
/// Unmatched attempts roll back before returning zero, so the mutation
/// dispatcher can resolve a hybrid grant and start a separate attempt.
pub async fn execute_audited_mutation(
    request: &AuditedMutation<'_>,
    database: &impl AuditDatabase,
) -> Result<u64, String> {
    execute_transactional_mutation(
        &TransactionalMutation {
            resource: request.resource,
            actor: request.actor,
            event_kind: Some(request.event_kind),
            record_id: request.record_id,
            action: request.action,
            statement: request.statement,
        },
        database,
    )
    .await
}

/// Execute one write attempt with optional lifecycle hooks and audit events in a single transaction.
///
/// Unmatched attempts roll back before returning zero, so the mutation
/// dispatcher can resolve a hybrid grant and start a separate attempt.
pub async fn execute_transactional_mutation(
    request: &TransactionalMutation<'_>,
    database: &impl AuditDatabase,
) -> Result<u64, String> {
    let run_delete_hooks =
        request.action == MutationAction::Delete && !request.resource.on_delete.is_empty();
    let tx = database.begin().await?;
    let result = async {
        let before = if request.event_kind.is_some() {
            tx.snapshot(request.resource, request.record_id).await?
        } else {
            None
        };
        let internal_before = if run_delete_hooks {
            tx.internal_snapshot(request.resource, request.record_id)
                .await?
        } else {
            None
        };
        let affected = tx.execute(request.statement).await?;
        if affected == 0 {
            return Ok(None);
        }
        if run_delete_hooks {
            let internal_before = internal_before.ok_or_else(|| {
                "deleted row could not be reloaded for lifecycle hooks".to_owned()
            })?;
            for statement in build_lifecycle_hook_statements(
                request.resource,
                &request.resource.on_delete,
                &internal_before,
            ) {
                tx.execute(&statement).await?;
            }
        }
        if let Some(event_kind) = request.event_kind {
            let after = match request.action {
                MutationAction::Update => Some(
                    tx.snapshot(request.resource, request.record_id)
                        .await?
                        .ok_or_else(|| "updated row could not be reloaded for audit".to_owned())?,
                ),
                MutationAction::Delete => {
                    if before.is_none() {
                        return Err("deleted row could not be reloaded for audit".to_owned());
                    }
                    None
                }
            };
            append_event(
                &tx,
                request.resource,
                &request.actor,
                event_kind,
                request.record_id,
                before.as_ref(),
                after.as_ref(),
            )
            .await?;
        }
        Ok(Some(affected))
    }
    .await;
    Ok(finish_transaction(tx, result).await?.unwrap_or(0))
}

/// Build the counter-update SQL statements for every matching lifecycle hook.
pub fn build_lifecycle_hook_statements(
    resource: &RuntimeResource,
    hooks: &[ResourceLifecycleHookSpec],
    internal_row: &Value,
) -> Vec<MutationStatement> {
    let mut statements = Vec::new();
    for hook in hooks {
        let matches_when = hook.when.iter().all(|condition| {
            let Some(actual) = internal_row.get(&condition.field) else {
                return false;
            };
            match &condition.value {
                LifecycleHookConditionValue::String(expected) => {
                    actual.as_str() == Some(expected.as_str())
                }
                LifecycleHookConditionValue::Integer(expected) => actual.as_i64() == Some(*expected),
                LifecycleHookConditionValue::Bool(expected) => actual.as_bool() == Some(*expected),
            }
        });
        if !matches_when {
            continue;
        }
        let Some(target_id) = internal_row
            .get(&hook.target_id_field)
            .and_then(Value::as_i64)
        else {
            continue;
        };
        let binds = match hook.action {
            LifecycleHookAction::Increment => vec![
                RuntimeBoundValue::Integer(hook.by),
                RuntimeBoundValue::Integer(target_id),
            ],
            LifecycleHookAction::Decrement => vec![
                RuntimeBoundValue::Integer(hook.by),
                RuntimeBoundValue::Integer(hook.by),
                RuntimeBoundValue::Integer(target_id),
            ],
        };
        statements.push(MutationStatement {
            sql: hook.counter_update_sql(resource.db),
            binds,
        });
    }
    statements
}

async fn append_event(
    tx: &impl AuditTransaction,
    resource: &RuntimeResource,
    actor: &AuditActor<'_>,
    event_kind: &str,
    record_id: i64,
    before: Option<&Value>,
    after: Option<&Value>,
) -> Result<(), String> {
    if let Some(statement) = build_audit_plan(resource, actor, event_kind, record_id, before, after)
        .map_err(|error| error.to_string())?
    {
        tx.execute(&statement).await?;
    }
    Ok(())
}

async fn finish_transaction<T>(
    tx: impl AuditTransaction,
    result: Result<Option<T>, String>,
) -> Result<Option<T>, String> {
    match result {
        Ok(Some(value)) => {
            tx.commit().await?;
            Ok(Some(value))
        }
        Ok(None) => {
            tx.rollback().await?;
            Ok(None)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

/// Build an audit insert for the caller's existing write transaction.
///
/// Snapshots already use the native response field names. No event is planned
/// when the resource has no audit sink.
pub fn build_audit_plan(
    resource: &RuntimeResource,
    actor: &AuditActor<'_>,
    event_kind: &str,
    record_id: i64,
    before: Option<&Value>,
    after: Option<&Value>,
) -> Result<Option<MutationStatement>, serde_json::Error> {
    let Some(audit) = &resource.audit else {
        return Ok(None);
    };
    let plan = plan_audit_insert(
        AuditInsert {
            sink_table: &audit.sink_table_name,
            resource_name: &resource.resource_name,
            event_kind,
            record_id,
            actor_user_id: (actor.user_id != 0).then_some(actor.user_id),
            actor_roles: actor.roles,
            before,
            after,
        },
        |index| resource.db.placeholder(index),
    )?;
    Ok(Some(MutationStatement {
        sql: plan.sql,
        binds: plan.binds,
    }))
}
