//! Batched read-side API field augmentation planning and execution.
//!
//! Executes `aggregate`, `exists`, and single-level `embed` API projections
//! using at most one secondary SQL query per active augmentation across an
//! entire item or collection response (zero N+1 queries).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::{
    model::{
        DbBackend, ReadAggregateOp, ReadAugmentValueSpec, ReadAugmentationKind,
        ReadAugmentationSpec,
    },
    native_resource::RuntimeBoundValue,
};

#[cfg(feature = "database-sqlx")]
use std::collections::{HashMap, HashSet};

#[cfg(feature = "native-sqlx")]
use std::sync::Arc;

/// Caller identity and claims used to bind `$user.id` and `$claim.<name>` predicates.
#[derive(Clone, Copy, Debug)]
pub struct AugmentPrincipal<'a> {
    /// Authenticated numeric user ID, or `None` for anonymous callers.
    pub user_id: Option<i64>,
    /// Claim values keyed by JWT claim name.
    pub claims: &'a BTreeMap<String, Value>,
}

/// Target resource read-policy filter pre-evaluated for the current caller.
#[derive(Clone, Debug, Default)]
pub struct PlannedAugmentPolicy {
    /// Whether the caller is permitted to read rows from the target resource.
    pub allowed: bool,
    /// Optional SQL predicate appended with `AND (...)` using backend placeholders.
    pub sql: Option<String>,
    /// Bind values matching the placeholders in `sql`.
    pub binds: Vec<RuntimeBoundValue>,
}

impl PlannedAugmentPolicy {
    /// Allow target reads with no additional row filter.
    pub fn allow_unfiltered() -> Self {
        Self {
            allowed: true,
            sql: None,
            binds: Vec::new(),
        }
    }

    /// Deny target reads so augmentations safely fall back to empty defaults (`0`, `false`, `[]`).
    pub fn deny() -> Self {
        Self {
            allowed: false,
            sql: None,
            binds: Vec::new(),
        }
    }
}

/// Parameterized secondary SQL query built for one batched read augmentation.
#[derive(Clone, Debug, PartialEq)]
pub struct AugmentQueryPlan {
    /// Complete SQL query with dialect-specific bind placeholders.
    pub sql: String,
    /// Bound parameter values in placeholder order.
    pub binds: Vec<RuntimeBoundValue>,
}

/// Deduplicate parent row IDs in deterministic ascending order.
pub fn unique_parent_ids(parent_ids: &[i64]) -> Vec<i64> {
    parent_ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Compute the 1-based placeholder index where target read-policy binds begin.
pub fn augment_policy_start_index(
    augmentation: &ReadAugmentationSpec,
    unique_parent_id_count: usize,
) -> usize {
    unique_parent_id_count + augmentation.conditions.len() + 1
}

/// Build the batched SQL query for an `aggregate` (`COUNT(*)`) augmentation.
///
/// Returns `None` when no rows can match (empty parent set, denied target read policy,
/// or an unauthenticated/missing `$user.id` / `$claim.*` predicate).
pub fn build_aggregate_count_plan(
    db: DbBackend,
    augmentation: &ReadAugmentationSpec,
    unique_parent_ids: &[i64],
    principal: &AugmentPrincipal<'_>,
    policy: &PlannedAugmentPolicy,
) -> Option<AugmentQueryPlan> {
    if !matches!(
        augmentation.kind,
        ReadAugmentationKind::Aggregate {
            op: ReadAggregateOp::Count
        }
    ) {
        return None;
    }
    let (where_sql, binds) =
        build_where_clause(db, augmentation, unique_parent_ids, principal, policy)?;
    let sql = format!(
        "SELECT {}, COUNT(*) FROM {} WHERE {} GROUP BY {}",
        augmentation.join_field, augmentation.target_table, where_sql, augmentation.join_field
    );
    Some(AugmentQueryPlan { sql, binds })
}

/// Build the batched SQL query for an `exists` augmentation.
///
/// Returns `None` when no rows can match (empty parent set, denied target read policy,
/// or an unauthenticated/missing `$user.id` / `$claim.*` predicate).
pub fn build_exists_plan(
    db: DbBackend,
    augmentation: &ReadAugmentationSpec,
    unique_parent_ids: &[i64],
    principal: &AugmentPrincipal<'_>,
    policy: &PlannedAugmentPolicy,
) -> Option<AugmentQueryPlan> {
    if !matches!(augmentation.kind, ReadAugmentationKind::Exists) {
        return None;
    }
    let (where_sql, binds) =
        build_where_clause(db, augmentation, unique_parent_ids, principal, policy)?;
    let sql = format!(
        "SELECT DISTINCT {} FROM {} WHERE {}",
        augmentation.join_field, augmentation.target_table, where_sql
    );
    Some(AugmentQueryPlan { sql, binds })
}

/// Build the batched SQL query for a single-level `embed` augmentation.
///
/// Includes `<join_field> AS __vsr_join_id` alongside `*` so callers can group
/// embedded rows by parent ID even if `join_field` is hidden in the API projection.
pub fn build_embed_plan(
    db: DbBackend,
    augmentation: &ReadAugmentationSpec,
    unique_parent_ids: &[i64],
    principal: &AugmentPrincipal<'_>,
    policy: &PlannedAugmentPolicy,
) -> Option<AugmentQueryPlan> {
    let ReadAugmentationKind::Embed {
        sort_by,
        sort_order,
        ..
    } = &augmentation.kind
    else {
        return None;
    };
    let (where_sql, binds) =
        build_where_clause(db, augmentation, unique_parent_ids, principal, policy)?;
    let order_sql = match sort_by {
        Some(column) if column != &augmentation.target_id_column => format!(
            "{} {}, {} {}",
            column,
            sort_order.sql(),
            augmentation.target_id_column,
            sort_order.sql()
        ),
        _ => format!("{} {}", augmentation.target_id_column, sort_order.sql()),
    };
    let sql = format!(
        "SELECT *, {} AS __vsr_join_id FROM {} WHERE {} ORDER BY {}",
        augmentation.join_field, augmentation.target_table, where_sql, order_sql
    );
    Some(AugmentQueryPlan { sql, binds })
}

fn build_where_clause(
    db: DbBackend,
    augmentation: &ReadAugmentationSpec,
    unique_parent_ids: &[i64],
    principal: &AugmentPrincipal<'_>,
    policy: &PlannedAugmentPolicy,
) -> Option<(String, Vec<RuntimeBoundValue>)> {
    if unique_parent_ids.is_empty() || !policy.allowed {
        return None;
    }

    let mut binds = Vec::with_capacity(
        unique_parent_ids.len() + augmentation.conditions.len() + policy.binds.len(),
    );
    let mut placeholders = Vec::with_capacity(unique_parent_ids.len());
    for (idx, parent_id) in unique_parent_ids.iter().enumerate() {
        placeholders.push(db.placeholder(idx + 1));
        binds.push(RuntimeBoundValue::Integer(*parent_id));
    }

    let mut clauses = vec![format!(
        "{} IN ({})",
        augmentation.join_field,
        placeholders.join(", ")
    )];

    for (next_index, condition) in
        (unique_parent_ids.len() + 1..).zip(&augmentation.conditions)
    {
        let bound = match &condition.value {
            ReadAugmentValueSpec::ParentId => return None,
            ReadAugmentValueSpec::UserId => RuntimeBoundValue::Integer(principal.user_id?),
            ReadAugmentValueSpec::Claim(claim_name) => {
                bound_value_from_claim(principal.claims.get(claim_name)?)?
            }
            ReadAugmentValueSpec::String(value) => RuntimeBoundValue::Text(value.clone()),
            ReadAugmentValueSpec::Integer(value) => RuntimeBoundValue::Integer(*value),
            ReadAugmentValueSpec::Bool(value) => RuntimeBoundValue::Bool(*value),
        };
        clauses.push(format!("{} = {}", condition.field, db.placeholder(next_index)));
        binds.push(bound);
    }

    if let Some(policy_sql) = policy.sql.as_deref() {
        clauses.push(format!("({policy_sql})"));
        binds.extend(policy.binds.iter().cloned());
    }

    Some((clauses.join(" AND "), binds))
}

fn bound_value_from_claim(value: &Value) -> Option<RuntimeBoundValue> {
    match value {
        Value::Bool(value) => Some(RuntimeBoundValue::Bool(*value)),
        Value::Number(value) => value.as_i64().map(RuntimeBoundValue::Integer),
        Value::String(value) => Some(RuntimeBoundValue::Text(value.clone())),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

#[cfg(feature = "database-sqlx")]
fn bind_db_query<'q>(
    query: crate::db::Query<'q>,
    value: &RuntimeBoundValue,
) -> crate::db::Query<'q> {
    match value {
        RuntimeBoundValue::Null => query.bind::<Option<String>>(None),
        RuntimeBoundValue::Bool(value) => query.bind(*value),
        RuntimeBoundValue::Integer(value) => query.bind(*value),
        RuntimeBoundValue::Real(value) => query.bind(*value),
        RuntimeBoundValue::Text(value) => query.bind(value.clone()),
    }
}

#[cfg(feature = "database-sqlx")]
fn bind_db_query_as<'q, T>(
    query: crate::db::QueryAs<'q, T>,
    value: &RuntimeBoundValue,
) -> crate::db::QueryAs<'q, T> {
    match value {
        RuntimeBoundValue::Null => query.bind::<Option<String>>(None),
        RuntimeBoundValue::Bool(value) => query.bind(*value),
        RuntimeBoundValue::Integer(value) => query.bind(*value),
        RuntimeBoundValue::Real(value) => query.bind(*value),
        RuntimeBoundValue::Text(value) => query.bind(value.clone()),
    }
}

#[cfg(feature = "database-sqlx")]
fn bind_db_query_scalar<'q, T>(
    query: crate::db::QueryScalar<'q, T>,
    value: &RuntimeBoundValue,
) -> crate::db::QueryScalar<'q, T> {
    match value {
        RuntimeBoundValue::Null => query.bind::<Option<String>>(None),
        RuntimeBoundValue::Bool(value) => query.bind(*value),
        RuntimeBoundValue::Integer(value) => query.bind(*value),
        RuntimeBoundValue::Real(value) => query.bind(*value),
        RuntimeBoundValue::Text(value) => query.bind(value.clone()),
    }
}

/// Execute a batched `COUNT(*)` augmentation and return counts keyed by parent ID.
#[cfg(feature = "database-sqlx")]
pub async fn execute_aggregate_count<E>(
    executor: &E,
    db: DbBackend,
    augmentation: &ReadAugmentationSpec,
    unique_parent_ids: &[i64],
    principal: &AugmentPrincipal<'_>,
    policy: &PlannedAugmentPolicy,
) -> Result<HashMap<i64, i64>, String>
where
    E: crate::db::DbExecutor + Sync + ?Sized,
{
    let Some(plan) =
        build_aggregate_count_plan(db, augmentation, unique_parent_ids, principal, policy)
    else {
        return Ok(HashMap::new());
    };
    let mut request = crate::db::query(&plan.sql);
    for bind in &plan.binds {
        request = bind_db_query(request, bind);
    }
    let rows = request
        .fetch_all(executor)
        .await
        .map_err(|error| error.to_string())?;

    let mut counts = HashMap::with_capacity(rows.len());
    for row in rows {
        use sqlx::Row;
        let parent_id: i64 = row.try_get(0).map_err(|error| error.to_string())?;
        let count: i64 = row.try_get(1).map_err(|error| error.to_string())?;
        counts.insert(parent_id, count);
    }
    Ok(counts)
}

/// Execute a batched `EXISTS` augmentation and return the set of matching parent IDs.
#[cfg(feature = "database-sqlx")]
pub async fn execute_exists<E>(
    executor: &E,
    db: DbBackend,
    augmentation: &ReadAugmentationSpec,
    unique_parent_ids: &[i64],
    principal: &AugmentPrincipal<'_>,
    policy: &PlannedAugmentPolicy,
) -> Result<HashSet<i64>, String>
where
    E: crate::db::DbExecutor + Sync + ?Sized,
{
    let Some(plan) = build_exists_plan(db, augmentation, unique_parent_ids, principal, policy)
    else {
        return Ok(HashSet::new());
    };
    let mut request = crate::db::query_scalar::<sqlx::Any, i64>(&plan.sql);
    for bind in &plan.binds {
        request = bind_db_query_scalar(request, bind);
    }
    let ids = request
        .fetch_all(executor)
        .await
        .map_err(|error| error.to_string())?;
    Ok(ids.into_iter().collect())
}

/// Execute a batched typed `embed` query for generated proc-macro/emitted resource structs.
#[cfg(feature = "database-sqlx")]
pub async fn execute_embed_typed<T, E>(
    executor: &E,
    db: DbBackend,
    augmentation: &ReadAugmentationSpec,
    unique_parent_ids: &[i64],
    principal: &AugmentPrincipal<'_>,
    policy: &PlannedAugmentPolicy,
) -> Result<Vec<T>, String>
where
    T: for<'row> sqlx::FromRow<'row, sqlx::any::AnyRow> + Send + Unpin,
    E: crate::db::DbExecutor + Sync + ?Sized,
{
    let Some(plan) = build_embed_plan(db, augmentation, unique_parent_ids, principal, policy)
    else {
        return Ok(Vec::new());
    };
    let mut request = crate::db::query_as::<sqlx::Any, T>(&plan.sql);
    for bind in &plan.binds {
        request = bind_db_query_as(request, bind);
    }
    request
        .fetch_all(executor)
        .await
        .map_err(|error| error.to_string())
}

/// Execute active read augmentations for native `vsr serve` responses in place.
///
/// Only augmentations included in `context_fields` (when a response context is active)
/// execute secondary queries.
#[cfg(feature = "native-sqlx")]
#[allow(clippy::too_many_arguments)]
pub async fn apply_native_read_augmentations<E>(
    resource: &crate::native_resource::RuntimeResource,
    all_resources: &[Arc<crate::native_resource::RuntimeResource>],
    items: &mut [Value],
    context_fields: Option<&[String]>,
    principal: &crate::native_policy_sql::PolicyPrincipal<'_>,
    roles: &[String],
    is_authenticated: bool,
    executor: &E,
) -> Result<(), String>
where
    E: crate::db::DbExecutor + Sync + ?Sized,
{
    if resource.read_augmentations.is_empty() || items.is_empty() {
        return Ok(());
    }

    let item_ids = items
        .iter()
        .map(|item| {
            item.as_object()
                .and_then(|object| object.get(&resource.id_api_name))
                .and_then(Value::as_i64)
        })
        .collect::<Vec<_>>();
    let raw_parent_ids = item_ids.iter().flatten().copied().collect::<Vec<_>>();
    let dedup_ids = unique_parent_ids(&raw_parent_ids);
    let augment_principal = AugmentPrincipal {
        user_id: is_authenticated.then_some(principal.user_id),
        claims: principal.claims,
    };
    let is_admin = roles.iter().any(|role| role == "admin");

    for augmentation in &resource.read_augmentations {
        if let Some(allowed_fields) = context_fields
            && !allowed_fields
                .iter()
                .any(|field| field == &augmentation.api_name)
        {
            continue;
        }

        let target = all_resources
            .iter()
            .find(|candidate| candidate.resource_name == augmentation.target_resource)
            .ok_or_else(|| {
                format!(
                    "read augmentation `{}` references unknown target resource `{}`",
                    augmentation.api_name, augmentation.target_resource
                )
            })?;

        let policy = plan_native_target_policy(
            target,
            all_resources,
            principal,
            roles,
            is_authenticated,
            is_admin,
            augment_policy_start_index(augmentation, dedup_ids.len()),
        )?;

        apply_one_native_augmentation(
            resource,
            target,
            augmentation,
            items,
            &item_ids,
            &dedup_ids,
            &augment_principal,
            &policy,
            executor,
        )
        .await?;
    }

    Ok(())
}

#[cfg(feature = "native-sqlx")]
#[allow(clippy::too_many_arguments)]
async fn apply_one_native_augmentation<E>(
    resource: &crate::native_resource::RuntimeResource,
    target: &crate::native_resource::RuntimeResource,
    augmentation: &ReadAugmentationSpec,
    items: &mut [Value],
    item_ids: &[Option<i64>],
    dedup_ids: &[i64],
    augment_principal: &AugmentPrincipal<'_>,
    policy: &PlannedAugmentPolicy,
    executor: &E,
) -> Result<(), String>
where
    E: crate::db::DbExecutor + Sync + ?Sized,
{
    match &augmentation.kind {
        ReadAugmentationKind::Aggregate {
            op: ReadAggregateOp::Count,
        } => {
            let counts = execute_aggregate_count(
                executor,
                resource.db,
                augmentation,
                dedup_ids,
                augment_principal,
                policy,
            )
            .await?;
            for (item, parent_id) in items.iter_mut().zip(item_ids.iter()) {
                if let Some(object) = item.as_object_mut() {
                    let count = parent_id
                        .and_then(|id| counts.get(&id).copied())
                        .unwrap_or(0);
                    object.insert(augmentation.api_name.clone(), Value::from(count));
                }
            }
        }
        ReadAugmentationKind::Exists => {
            let matched = execute_exists(
                executor,
                resource.db,
                augmentation,
                dedup_ids,
                augment_principal,
                policy,
            )
            .await?;
            for (item, parent_id) in items.iter_mut().zip(item_ids.iter()) {
                if let Some(object) = item.as_object_mut() {
                    let exists = parent_id.is_some_and(|id| matched.contains(&id));
                    object.insert(augmentation.api_name.clone(), Value::Bool(exists));
                }
            }
        }
        ReadAugmentationKind::Embed { limit, .. } => {
            let mut grouped = execute_embed_native(
                executor,
                target,
                resource.db,
                augmentation,
                dedup_ids,
                augment_principal,
                policy,
                *limit,
            )
            .await?;
            for (item, parent_id) in items.iter_mut().zip(item_ids.iter()) {
                if let Some(object) = item.as_object_mut() {
                    let embedded = parent_id
                        .and_then(|id| grouped.remove(&id))
                        .unwrap_or_default();
                    object.insert(augmentation.api_name.clone(), Value::Array(embedded));
                }
            }
        }
    }
    Ok(())
}

#[cfg(feature = "native-sqlx")]
#[allow(clippy::too_many_arguments)]
async fn execute_embed_native<E>(
    executor: &E,
    target: &crate::native_resource::RuntimeResource,
    db: DbBackend,
    augmentation: &ReadAugmentationSpec,
    unique_parent_ids: &[i64],
    principal: &AugmentPrincipal<'_>,
    policy: &PlannedAugmentPolicy,
    limit: u32,
) -> Result<HashMap<i64, Vec<Value>>, String>
where
    E: crate::db::DbExecutor + Sync + ?Sized,
{
    let Some(plan) = build_embed_plan(db, augmentation, unique_parent_ids, principal, policy)
    else {
        return Ok(HashMap::new());
    };
    let mut request = crate::db::query(&plan.sql);
    for bind in &plan.binds {
        request = bind_db_query(request, bind);
    }
    let rows = request
        .fetch_all(executor)
        .await
        .map_err(|error| error.to_string())?;

    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut grouped: HashMap<i64, Vec<Value>> = HashMap::new();
    for row in &rows {
        use sqlx::Row;
        let parent_id: i64 = row
            .try_get("__vsr_join_id")
            .map_err(|error| error.to_string())?;
        let bucket = grouped.entry(parent_id).or_default();
        if bucket.len() >= limit {
            continue;
        }
        let encoded =
            crate::native_sqlx::row_to_json(target, row).map_err(|error| error.to_string())?;
        bucket.push(encoded);
    }
    Ok(grouped)
}

#[cfg(feature = "native-sqlx")]
fn plan_native_target_policy(
    target: &crate::native_resource::RuntimeResource,
    all_resources: &[Arc<crate::native_resource::RuntimeResource>],
    principal: &crate::native_policy_sql::PolicyPrincipal<'_>,
    roles: &[String],
    is_authenticated: bool,
    is_admin: bool,
    start_index: usize,
) -> Result<PlannedAugmentPolicy, String> {
    if target.read_requires_auth && !is_authenticated {
        return Ok(PlannedAugmentPolicy::deny());
    }
    if let Some(required_role) = target.roles.read.as_deref() {
        let has_role = if required_role == "admin" {
            is_admin
        } else {
            is_admin || roles.iter().any(|candidate| candidate == required_role)
        };
        if !has_role {
            return Ok(PlannedAugmentPolicy::deny());
        }
    }
    if target.policies.admin_bypass && is_admin {
        return Ok(PlannedAugmentPolicy::allow_unfiltered());
    }
    let Some(read_policy) = target.policies.read.as_ref() else {
        return Ok(PlannedAugmentPolicy::allow_unfiltered());
    };
    match crate::native_policy_sql::build_row_policy_plan(
        target,
        all_resources,
        read_policy,
        principal,
    )
    .map_err(|error| error.to_string())?
    {
        crate::native_policy_sql::PlanOutcome::Resolved(plan) => Ok(PlannedAugmentPolicy {
            allowed: true,
            sql: Some(crate::native_policy_sql::render_condition_with_placeholders(
                &plan.condition,
                target.db,
                start_index,
            )),
            binds: plan.binds,
        }),
        crate::native_policy_sql::PlanOutcome::Indeterminate => Ok(PlannedAugmentPolicy::deny()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;
    use crate::model::{ReadAugmentConditionSpec, ReadAugmentSortOrder};

    fn sample_count_spec() -> ReadAugmentationSpec {
        ReadAugmentationSpec {
            api_name: "upvote_count".into(),
            target_resource: "TopicEngagement".into(),
            target_table: "topic_engagement".into(),
            target_id_column: "id".into(),
            join_field: "topic_id".into(),
            conditions: vec![ReadAugmentConditionSpec {
                field: "engagement_type".into(),
                value: ReadAugmentValueSpec::String("upvote".into()),
            }],
            kind: ReadAugmentationKind::Aggregate {
                op: ReadAggregateOp::Count,
            },
        }
    }

    #[test]
    fn builds_batched_sql_for_aggregate_exists_and_embed() {
        let claims = BTreeMap::from([("tenant_id".to_owned(), json!(7))]);
        let principal = AugmentPrincipal {
            user_id: Some(42),
            claims: &claims,
        };
        let ids = unique_parent_ids(&[3, 1, 3, 2]);
        assert_eq!(ids, vec![1, 2, 3]);

        let count_spec = sample_count_spec();
        let policy = PlannedAugmentPolicy {
            allowed: true,
            sql: Some("tenant_id = $5".into()),
            binds: vec![RuntimeBoundValue::Integer(7)],
        };
        assert_eq!(augment_policy_start_index(&count_spec, ids.len()), 5);
        let plan = build_aggregate_count_plan(
            DbBackend::Postgres,
            &count_spec,
            &ids,
            &principal,
            &policy,
        )
        .expect("aggregate plan should build");
        assert_eq!(
            plan.sql,
            "SELECT topic_id, COUNT(*) FROM topic_engagement WHERE topic_id IN ($1, $2, $3) AND engagement_type = $4 AND (tenant_id = $5) GROUP BY topic_id"
        );
        assert_eq!(plan.binds.len(), 5);

        let exists_spec = ReadAugmentationSpec {
            api_name: "viewer_has_upvoted".into(),
            conditions: vec![
                ReadAugmentConditionSpec {
                    field: "user_id".into(),
                    value: ReadAugmentValueSpec::UserId,
                },
                ReadAugmentConditionSpec {
                    field: "engagement_type".into(),
                    value: ReadAugmentValueSpec::String("upvote".into()),
                },
            ],
            kind: ReadAugmentationKind::Exists,
            ..count_spec.clone()
        };
        let anon_principal = AugmentPrincipal {
            user_id: None,
            claims: &claims,
        };
        assert!(
            build_exists_plan(
                DbBackend::Sqlite,
                &exists_spec,
                &ids,
                &anon_principal,
                &PlannedAugmentPolicy::allow_unfiltered(),
            )
            .is_none()
        );
        let exists_plan = build_exists_plan(
            DbBackend::Sqlite,
            &exists_spec,
            &ids,
            &principal,
            &PlannedAugmentPolicy::allow_unfiltered(),
        )
        .expect("authenticated exists plan should build");
        assert_eq!(
            exists_plan.sql,
            "SELECT DISTINCT topic_id FROM topic_engagement WHERE topic_id IN (?, ?, ?) AND user_id = ? AND engagement_type = ?"
        );

        let embed_spec = ReadAugmentationSpec {
            api_name: "comments".into(),
            target_resource: "Comment".into(),
            target_table: "comment".into(),
            target_id_column: "id".into(),
            join_field: "topic_id".into(),
            conditions: Vec::new(),
            kind: ReadAugmentationKind::Embed {
                sort_by: Some("created_at".into()),
                sort_order: ReadAugmentSortOrder::Desc,
                limit: 25,
            },
        };
        let embed_plan = build_embed_plan(
            DbBackend::Sqlite,
            &embed_spec,
            &ids,
            &principal,
            &PlannedAugmentPolicy::allow_unfiltered(),
        )
        .expect("embed plan should build");
        assert_eq!(
            embed_plan.sql,
            "SELECT *, topic_id AS __vsr_join_id FROM comment WHERE topic_id IN (?, ?, ?) ORDER BY created_at DESC, id DESC"
        );
    }
}
