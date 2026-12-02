//! Pure authorization contract, compiled resource policy model, and simulation trace types.
//!
//! These types carry no database or HTTP framework dependencies so both the
//! compiler (`vsr-codegen`) and runtime (`rest_macro_core` / `vsr-runtime`)
//! share a single canonical representation.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::settings::AuthClaimType;

/// Default table name for persisted runtime scoped authorization assignments.
pub const AUTHORIZATION_RUNTIME_ASSIGNMENT_TABLE: &str = "authz_scoped_assignment";
/// Default table name for persisted runtime scoped authorization assignment audit events.
pub const AUTHORIZATION_RUNTIME_ASSIGNMENT_EVENT_TABLE: &str = "authz_scoped_assignment_event";
/// Default HTTP mount prefix for the runtime authorization management API.
pub const DEFAULT_AUTHORIZATION_MANAGEMENT_MOUNT: &str = "/authz/runtime";

/// CRUD action governed by an authorization rule or runtime permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationAction {
    /// Read single items or collections.
    Read,
    /// Create new items.
    Create,
    /// Update existing items.
    Update,
    /// Delete existing items.
    Delete,
}

/// Comparison operator used in a compiled authorization match rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationOperator {
    /// Equality against a principal, input, or literal value.
    Equals,
    /// Field must be `NULL`.
    IsNull,
    /// Field must not be `NULL`.
    IsNotNull,
}

/// Top-level authorization contract declared in a service schema.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationContract {
    /// Declared runtime authorization scopes (e.g., `Tenant`, `Project`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<AuthorizationScope>,
    /// Named permissions binding actions, resources, and scopes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<AuthorizationPermission>,
    /// Reusable permission bundles assignable as a template.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub templates: Vec<AuthorizationTemplate>,
    /// Per-resource hybrid enforcement settings combining static and runtime grants.
    #[serde(
        default,
        skip_serializing_if = "AuthorizationHybridEnforcementConfig::is_empty"
    )]
    pub hybrid_enforcement: AuthorizationHybridEnforcementConfig,
    /// Configuration for the built-in runtime authorization management endpoints.
    #[serde(
        default,
        skip_serializing_if = "AuthorizationManagementApiConfig::is_default"
    )]
    pub management_api: AuthorizationManagementApiConfig,
}

/// Built-in runtime authorization management API settings.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationManagementApiConfig {
    /// Whether the management endpoints are mounted.
    pub enabled: bool,
    /// HTTP mount prefix (defaults to [`DEFAULT_AUTHORIZATION_MANAGEMENT_MOUNT`]).
    pub mount: String,
}

/// Hybrid runtime enforcement configuration across resources.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationHybridEnforcementConfig {
    /// Resources opted into hybrid runtime enforcement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<AuthorizationHybridResource>,
}

/// Request surfaces from which a hybrid scope value may be derived.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationHybridScopeSources {
    /// Derive scope from a loaded item row (`GET`/`PUT`/`DELETE` item).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub item: bool,
    /// Derive scope from an exact collection query filter.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collection_filter: bool,
    /// Derive scope from a nested parent route parameter.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nested_parent: bool,
    /// Derive scope from a create request payload field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub create_payload: bool,
}

/// Specific hybrid scope derivation surface being simulated or enforced.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationHybridSource {
    /// Item row field.
    Item,
    /// Collection query filter parameter.
    CollectionFilter,
    /// Nested parent route identifier.
    NestedParent,
    /// Create request payload field.
    CreatePayload,
}

/// Hybrid authorization enforcement configuration for a single resource.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationHybridResource {
    /// Resource struct name.
    pub resource: String,
    /// Declared scope name evaluated at runtime.
    pub scope: String,
    /// Field on the resource that stores the scope identifier.
    pub scope_field: String,
    /// Enabled scope derivation surfaces.
    #[serde(
        default,
        skip_serializing_if = "AuthorizationHybridScopeSources::is_default"
    )]
    pub scope_sources: AuthorizationHybridScopeSources,
    /// CRUD actions covered by hybrid enforcement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<AuthorizationAction>,
}

impl Default for AuthorizationManagementApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mount: DEFAULT_AUTHORIZATION_MANAGEMENT_MOUNT.to_owned(),
        }
    }
}

impl AuthorizationManagementApiConfig {
    /// Returns `true` when management API settings match their defaults.
    pub fn is_default(config: &Self) -> bool {
        !config.enabled && config.mount == DEFAULT_AUTHORIZATION_MANAGEMENT_MOUNT
    }
}

impl AuthorizationHybridEnforcementConfig {
    /// Returns `true` when no resources opt into hybrid enforcement.
    pub fn is_empty(config: &Self) -> bool {
        config.resources.is_empty()
    }

    /// Look up hybrid enforcement configuration for `name`.
    pub fn resource(&self, name: &str) -> Option<&AuthorizationHybridResource> {
        self.resources
            .iter()
            .find(|resource| resource.resource == name)
    }
}

impl AuthorizationHybridScopeSources {
    /// Returns `true` when all scope derivation flags are disabled.
    pub fn is_default(config: &Self) -> bool {
        !config.item
            && !config.collection_filter
            && !config.nested_parent
            && !config.create_payload
    }

    /// Return the enabled scope-source labels in canonical order.
    pub fn labels(&self) -> Vec<&'static str> {
        let mut labels = Vec::new();
        if self.item {
            labels.push("item");
        }
        if self.collection_filter {
            labels.push("collection_filter");
        }
        if self.nested_parent {
            labels.push("nested_parent");
        }
        if self.create_payload {
            labels.push("create_payload");
        }
        labels
    }

    /// Whether `source` is enabled for this resource.
    pub fn supports(&self, source: AuthorizationHybridSource) -> bool {
        match source {
            AuthorizationHybridSource::Item => self.item,
            AuthorizationHybridSource::CollectionFilter => self.collection_filter,
            AuthorizationHybridSource::NestedParent => self.nested_parent,
            AuthorizationHybridSource::CreatePayload => self.create_payload,
        }
    }
}

impl AuthorizationHybridResource {
    /// Whether `action` is enabled for hybrid enforcement.
    pub fn supports_action(&self, action: AuthorizationAction) -> bool {
        self.actions.contains(&action)
    }

    /// Whether `action` supports item or create-payload hybrid enforcement.
    pub fn supports_item_action(&self, action: AuthorizationAction) -> bool {
        match action {
            AuthorizationAction::Read
            | AuthorizationAction::Update
            | AuthorizationAction::Delete => self.scope_sources.item && self.supports_action(action),
            AuthorizationAction::Create => {
                self.scope_sources.create_payload && self.supports_action(action)
            }
        }
    }

    /// Whether collection reads support hybrid scope-filter enforcement.
    pub fn supports_collection_read(&self) -> bool {
        self.scope_sources.collection_filter && self.supports_action(AuthorizationAction::Read)
    }

    /// Whether nested reads support hybrid parent-scope enforcement.
    pub fn supports_nested_read(&self) -> bool {
        self.scope_sources.nested_parent && self.supports_action(AuthorizationAction::Read)
    }
}

/// Named authorization scope declared in the service contract.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScope {
    /// Scope identifier.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional parent scope name in a hierarchy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// Named permission granting actions on resources within optional scopes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationPermission {
    /// Permission identifier.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// CRUD actions covered by this permission.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<AuthorizationAction>,
    /// Target resource names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    /// Allowed scope names (empty means any declared scope).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

/// Named bundle of permissions assignable within optional scopes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationTemplate {
    /// Template identifier.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Permission names included in this template.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    /// Allowed scope names (empty means any declared scope).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

/// Concrete scope binding (scope name + scope value).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScopeBinding {
    /// Declared scope name.
    pub scope: String,
    /// Concrete scope instance value.
    pub value: String,
}

/// Target of a runtime scoped assignment (a permission or template).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthorizationScopedAssignmentTarget {
    /// Grants a single named permission.
    Permission {
        /// Permission name.
        name: String,
    },
    /// Grants all permissions inside a named template.
    Template {
        /// Template name.
        name: String,
    },
}

/// In-memory scoped assignment passed to simulation or runtime evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScopedAssignment {
    /// Unique assignment identifier.
    pub id: String,
    /// Permission or template granted by this assignment.
    pub target: AuthorizationScopedAssignmentTarget,
    /// Scope binding to which the grant applies.
    pub scope: AuthorizationScopeBinding,
}

/// Input payload for runtime scoped access checks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationRuntimeAccessInput {
    /// Target resource name.
    pub resource: String,
    /// Target CRUD action.
    pub action: AuthorizationAction,
    /// Target scope binding.
    pub scope: AuthorizationScopeBinding,
    /// Optional user ID override (defaults to the caller).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<i64>,
}

/// Result returned by a runtime scoped access evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationRuntimeAccessResult {
    /// Subject user ID.
    pub user_id: i64,
    /// Compiled resource rule ID.
    pub resource_id: String,
    /// Resource struct name.
    pub resource: String,
    /// Compiled action rule ID.
    pub action_id: String,
    /// Evaluated CRUD action.
    pub action: AuthorizationAction,
    /// Evaluated scope binding.
    pub scope: AuthorizationScopeBinding,
    /// Whether runtime assignments granted access.
    pub allowed: bool,
    /// Matching permission names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_permissions: Vec<String>,
    /// Matching template names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_templates: Vec<String>,
    /// Detailed evaluation traces for each runtime assignment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_assignments: Vec<AuthorizationScopedAssignmentTrace>,
    /// Human-readable explanatory notes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Compiled authorization model for an entire service.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationModel {
    /// Service authorization contract (scopes, permissions, templates, hybrid config).
    #[serde(default, skip_serializing_if = "AuthorizationContract::is_empty")]
    pub contract: AuthorizationContract,
    /// Compiled authorization rules for each resource.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<ResourceAuthorization>,
}

/// Compiled authorization rules for a single resource.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResourceAuthorization {
    /// Stable rule ID for the resource.
    pub id: String,
    /// Resource struct name.
    pub resource: String,
    /// Backing database table name.
    pub table: String,
    /// Whether the `admin` role bypasses row filters.
    #[serde(default = "default_admin_bypass")]
    pub admin_bypass: bool,
    /// Compiled per-action rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ActionAuthorization>,
}

/// Compiled authorization rules for one CRUD action on a resource.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActionAuthorization {
    /// Stable rule ID for the action.
    pub id: String,
    /// CRUD action governed by this entry.
    pub action: AuthorizationAction,
    /// Optional rule ID for the role requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_rule_id: Option<String>,
    /// Optional required role name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_role: Option<String>,
    /// Optional row-level filter or create requirement predicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<AuthorizationCondition>,
    /// Create-time field assignments derived from principal values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignments: Vec<AuthorizationAssignment>,
}

/// Boolean predicate tree evaluated against a resource row or create payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthorizationCondition {
    /// Single field comparison.
    Match(AuthorizationMatch),
    /// Logical conjunction (`AND`).
    All {
        /// Stable rule ID.
        id: String,
        /// Child predicates.
        conditions: Vec<AuthorizationCondition>,
    },
    /// Logical disjunction (`OR`).
    Any {
        /// Stable rule ID.
        id: String,
        /// Child predicates.
        conditions: Vec<AuthorizationCondition>,
    },
    /// Logical negation (`NOT`).
    Not {
        /// Stable rule ID.
        id: String,
        /// Negated predicate.
        condition: Box<AuthorizationCondition>,
    },
    /// Correlated `EXISTS` predicate against a related resource table.
    Exists {
        /// Stable rule ID.
        id: String,
        /// Related resource struct name.
        resource: String,
        /// Related database table name.
        table: String,
        /// Predicates evaluated against each related row.
        conditions: Vec<AuthorizationExistsCondition>,
    },
}

/// Single field predicate inside an [`AuthorizationCondition`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationMatch {
    /// Stable rule ID.
    pub id: String,
    /// Field name being inspected.
    pub field: String,
    /// Comparison operator.
    pub operator: AuthorizationOperator,
    /// Optional right-hand value source (for `Equals`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<AuthorizationValueSource>,
}

/// Predicate evaluated inside a correlated `EXISTS` clause.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthorizationExistsCondition {
    /// Compare a related-row field against a principal/input/literal value.
    Match(AuthorizationMatch),
    /// Join a related-row field against a field on the current row.
    CurrentRowField {
        /// Stable rule ID.
        id: String,
        /// Field name on the related table.
        field: String,
        /// Field name on the current resource row.
        row_field: String,
    },
    /// Logical conjunction (`AND`).
    All {
        /// Stable rule ID.
        id: String,
        /// Child predicates.
        conditions: Vec<AuthorizationExistsCondition>,
    },
    /// Logical disjunction (`OR`).
    Any {
        /// Stable rule ID.
        id: String,
        /// Child predicates.
        conditions: Vec<AuthorizationExistsCondition>,
    },
    /// Logical negation (`NOT`).
    Not {
        /// Stable rule ID.
        id: String,
        /// Negated predicate.
        condition: Box<AuthorizationExistsCondition>,
    },
}

/// Create-time field stamp compiled into the authorization model.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationAssignment {
    /// Stable rule ID.
    pub id: String,
    /// Target field name stamped on create.
    pub field: String,
    /// Principal or input source providing the stamped value.
    pub source: AuthorizationValueSource,
}

/// Value source referenced by an authorization rule or assignment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthorizationValueSource {
    /// Authenticated user's numeric ID.
    UserId,
    /// Named claim from the authenticated principal.
    Claim {
        /// Claim name.
        name: String,
        /// Expected claim scalar type.
        ty: AuthClaimType,
    },
    /// Field value provided in the create input payload.
    InputField {
        /// Input field name.
        name: String,
    },
    /// Compile-time literal value.
    Literal {
        /// Literal scalar value.
        value: AuthorizationLiteralValue,
    },
}

/// Scalar literal used inside an [`AuthorizationValueSource`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AuthorizationLiteralValue {
    /// UTF-8 string literal.
    String(String),
    /// 64-bit signed integer literal.
    I64(i64),
    /// Boolean literal.
    Bool(bool),
}

/// High-level authorization simulation decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationOutcome {
    /// Request is permitted.
    Allowed,
    /// Request is denied.
    Denied,
    /// Simulation lacked required row/related-row data to decide definitively.
    Incomplete,
}

/// Input scenario for simulating an authorization check.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationSimulationInput {
    /// CRUD action being simulated.
    pub action: AuthorizationAction,
    /// Simulated authenticated user ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<i64>,
    /// Simulated principal roles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Simulated principal claims.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claims: BTreeMap<String, Value>,
    /// Simulated existing resource row fields.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub row: BTreeMap<String, Value>,
    /// Simulated create/update proposed payload fields.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub proposed: BTreeMap<String, Value>,
    /// Simulated related rows keyed by resource or table name for `EXISTS` policies.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub related_rows: BTreeMap<String, Vec<BTreeMap<String, Value>>>,
    /// Simulated runtime scope binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<AuthorizationScopeBinding>,
    /// Simulated hybrid scope derivation surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid_source: Option<AuthorizationHybridSource>,
    /// Simulated runtime scoped assignments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scoped_assignments: Vec<AuthorizationScopedAssignment>,
}

/// Detailed result and trace of an authorization simulation.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationSimulationResult {
    /// Compiled resource rule ID.
    pub resource_id: String,
    /// Resource struct name.
    pub resource: String,
    /// Compiled action rule ID.
    pub action_id: String,
    /// Evaluated CRUD action.
    pub action: AuthorizationAction,
    /// Resulting decision.
    pub outcome: AuthorizationOutcome,
    /// Convenience boolean matching `outcome == AuthorizationOutcome::Allowed`.
    pub allowed: bool,
    /// Whether the simulated principal holds the `admin` role.
    pub admin: bool,
    /// Whether the static role requirement passed.
    pub role_check_passed: bool,
    /// Optional rule ID for the role requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_rule_id: Option<String>,
    /// Optional required role name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_role: Option<String>,
    /// Whether `admin_bypass` skipped row-filter evaluation.
    pub admin_bypass_applied: bool,
    /// Row-filter evaluation trace, if evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<AuthorizationConditionTrace>,
    /// Create-time assignment traces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignments: Vec<AuthorizationAssignmentTrace>,
    /// Resolved scope binding, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<AuthorizationScopeBinding>,
    /// Runtime assignment evaluation traces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_assignments: Vec<AuthorizationScopedAssignmentTrace>,
    /// Resolved runtime permission names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_permissions: Vec<String>,
    /// Resolved runtime template names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_templates: Vec<String>,
    /// Resource fields governed by policies or create assignments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controlled_fields: Vec<String>,
    /// Hybrid enforcement trace, when `hybrid_source` was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid: Option<AuthorizationHybridSimulationTrace>,
    /// Human-readable explanatory notes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Evaluation trace for hybrid static + runtime authorization behavior.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationHybridSimulationTrace {
    /// Simulated hybrid scope derivation surface.
    pub source: AuthorizationHybridSource,
    /// Derived scope binding, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<AuthorizationScopeBinding>,
    /// Whether runtime scoped grants authorized the action.
    pub runtime_allowed: bool,
    /// Effective combined outcome.
    pub effective_outcome: AuthorizationOutcome,
    /// Convenience boolean for `effective_outcome == Allowed`.
    pub effective_allowed: bool,
    /// Whether hybrid runtime fallback overrode a static denial.
    pub fallback_applied: bool,
    /// Whether a collection/nested read would skip static row filtering.
    pub skip_static_row_policy: bool,
    /// Human-readable explanatory notes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Evaluation trace for an [`AuthorizationCondition`] node.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthorizationConditionTrace {
    /// Leaf field-match trace.
    Match {
        /// Stable rule ID.
        id: String,
        /// Inspected field name.
        field: String,
        /// Evaluated operator.
        operator: AuthorizationOperator,
        /// Right-hand value source, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<AuthorizationValueSource>,
        /// Observed row value, if present.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        row_value: Option<Value>,
        /// Resolved source value, if present.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_value: Option<Value>,
        /// Whether the match succeeded.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Whether the inspected field was absent from the row.
        missing_field: bool,
        /// Whether the principal/input value source was absent.
        missing_source: bool,
    },
    /// Conjunction (`AND`) trace.
    All {
        /// Stable rule ID.
        id: String,
        /// Combined match result.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Child traces.
        conditions: Vec<AuthorizationConditionTrace>,
    },
    /// Disjunction (`OR`) trace.
    Any {
        /// Stable rule ID.
        id: String,
        /// Combined match result.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Child traces.
        conditions: Vec<AuthorizationConditionTrace>,
    },
    /// Negation (`NOT`) trace.
    Not {
        /// Stable rule ID.
        id: String,
        /// Combined match result.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Negated child trace.
        condition: Box<AuthorizationConditionTrace>,
    },
    /// Correlated `EXISTS` trace.
    Exists {
        /// Stable rule ID.
        id: String,
        /// Related resource struct name.
        resource: String,
        /// Related table name.
        table: String,
        /// Whether any related row satisfied all child conditions.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Number of supplied related rows.
        related_row_count: usize,
        /// Index of the first matching related row, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_row_index: Option<usize>,
        /// Whether related rows were not supplied in the simulation input.
        missing_related_rows: bool,
        /// Whether supplied related rows lacked referenced fields.
        missing_related_fields: bool,
        /// Child traces for the matched (or representative) related row.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        conditions: Vec<AuthorizationExistsConditionTrace>,
        /// Optional diagnostic note.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
}

/// Evaluation trace for a create-time field assignment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationAssignmentTrace {
    /// Stable rule ID.
    pub id: String,
    /// Target field name.
    pub field: String,
    /// Configured value source.
    pub source: AuthorizationValueSource,
    /// Resolved source value, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_value: Option<Value>,
    /// Caller-proposed value, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_value: Option<Value>,
    /// Effective value that would be written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_value: Option<Value>,
    /// Whether an admin override is permitted for this assignment.
    pub admin_override_allowed: bool,
    /// Whether an admin override was applied.
    pub admin_override_applied: bool,
    /// Whether no effective value could be resolved.
    pub missing_source: bool,
}

/// Evaluation trace for a predicate inside an `EXISTS` condition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthorizationExistsConditionTrace {
    /// Related-row field comparison against a value source.
    Match {
        /// Stable rule ID.
        id: String,
        /// Related-row field name.
        field: String,
        /// Evaluated operator.
        operator: AuthorizationOperator,
        /// Right-hand value source, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<AuthorizationValueSource>,
        /// Resolved source value, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_value: Option<Value>,
        /// Observed related-row field value, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        related_value: Option<Value>,
        /// Whether the match succeeded.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Whether the value source was absent.
        missing_source: bool,
        /// Whether the field was absent from the related row.
        missing_related_field: bool,
    },
    /// Join comparison between a related-row field and a current-row field.
    CurrentRowField {
        /// Stable rule ID.
        id: String,
        /// Related-row field name.
        field: String,
        /// Current-row field name.
        row_field: String,
        /// Observed current-row field value, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        row_value: Option<Value>,
        /// Observed related-row field value, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        related_value: Option<Value>,
        /// Whether the join matched.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Whether the field was absent from the current row.
        missing_row_field: bool,
        /// Whether the field was absent from the related row.
        missing_related_field: bool,
    },
    /// Conjunction (`AND`) trace.
    All {
        /// Stable rule ID.
        id: String,
        /// Combined match result.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Child traces.
        conditions: Vec<AuthorizationExistsConditionTrace>,
    },
    /// Disjunction (`OR`) trace.
    Any {
        /// Stable rule ID.
        id: String,
        /// Combined match result.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Child traces.
        conditions: Vec<AuthorizationExistsConditionTrace>,
    },
    /// Negation (`NOT`) trace.
    Not {
        /// Stable rule ID.
        id: String,
        /// Combined match result.
        matched: bool,
        /// Whether missing inputs prevented a definite result.
        indeterminate: bool,
        /// Negated child trace.
        condition: Box<AuthorizationExistsConditionTrace>,
    },
}

/// Evaluation trace for a single runtime scoped assignment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScopedAssignmentTrace {
    /// Assignment identifier.
    pub id: String,
    /// Granted permission or template.
    pub target: AuthorizationScopedAssignmentTarget,
    /// Scope binding on the assignment.
    pub scope: AuthorizationScopeBinding,
    /// Whether the assignment's scope matched the target scope.
    pub scope_matched: bool,
    /// Whether the assignment's permission/template matched the target resource action.
    pub target_matched: bool,
    /// Creation timestamp, if persisted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Creator user ID, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_user_id: Option<i64>,
    /// Expiration timestamp, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Whether the assignment was expired at evaluation time.
    pub expired: bool,
    /// Resolved permissions contributed by this assignment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_permissions: Vec<String>,
    /// Resolved template name contributed by this assignment, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_template: Option<String>,
}

pub(super) const fn default_admin_bypass() -> bool {
    true
}

impl AuthorizationContract {
    /// Returns `true` when no scopes, permissions, templates, hybrid rules, or management API are configured.
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
            && self.permissions.is_empty()
            && self.templates.is_empty()
            && self.hybrid_enforcement.resources.is_empty()
            && !self.management_api.enabled
    }

    /// Look up a declared scope by name.
    pub fn scope(&self, name: &str) -> Option<&AuthorizationScope> {
        self.scopes.iter().find(|scope| scope.name == name)
    }

    /// Look up a declared permission by name.
    pub fn permission(&self, name: &str) -> Option<&AuthorizationPermission> {
        self.permissions
            .iter()
            .find(|permission| permission.name == name)
    }

    /// Look up a declared template by name.
    pub fn template(&self, name: &str) -> Option<&AuthorizationTemplate> {
        self.templates.iter().find(|template| template.name == name)
    }

    /// Look up hybrid enforcement configuration for a resource by name.
    pub fn hybrid_resource(&self, name: &str) -> Option<&AuthorizationHybridResource> {
        self.hybrid_enforcement.resource(name)
    }
}

impl AuthorizationCondition {
    /// Collapse a list of predicates into an `All` conjunction (or single/none).
    pub fn all(conditions: Vec<Self>) -> Option<Self> {
        collapse_conditions(conditions, |conditions| Self::All {
            id: "condition.all".to_owned(),
            conditions,
        })
    }

    /// Collapse a list of predicates into an `Any` disjunction (or single/none).
    pub fn any(conditions: Vec<Self>) -> Option<Self> {
        collapse_conditions(conditions, |conditions| Self::Any {
            id: "condition.any".to_owned(),
            conditions,
        })
    }

    pub(super) fn collect_fields(&self, fields: &mut BTreeSet<String>) {
        match self {
            Self::Match(rule) => {
                fields.insert(rule.field.clone());
            }
            Self::All { conditions, .. } | Self::Any { conditions, .. } => {
                for condition in conditions {
                    condition.collect_fields(fields);
                }
            }
            Self::Not { condition, .. } => condition.collect_fields(fields),
            Self::Exists { conditions, .. } => {
                for condition in conditions {
                    collect_exists_controlled_fields(condition, fields);
                }
            }
        }
    }
}

fn collect_exists_controlled_fields(
    condition: &AuthorizationExistsCondition,
    fields: &mut BTreeSet<String>,
) {
    match condition {
        AuthorizationExistsCondition::Match(_) => {}
        AuthorizationExistsCondition::CurrentRowField { row_field, .. } => {
            fields.insert(row_field.clone());
        }
        AuthorizationExistsCondition::All { conditions, .. }
        | AuthorizationExistsCondition::Any { conditions, .. } => {
            for condition in conditions {
                collect_exists_controlled_fields(condition, fields);
            }
        }
        AuthorizationExistsCondition::Not { condition, .. } => {
            collect_exists_controlled_fields(condition, fields);
        }
    }
}

fn collapse_conditions(
    mut conditions: Vec<AuthorizationCondition>,
    wrap: impl FnOnce(Vec<AuthorizationCondition>) -> AuthorizationCondition,
) -> Option<AuthorizationCondition> {
    match conditions.len() {
        0 => None,
        1 => conditions.pop(),
        _ => Some(wrap(conditions)),
    }
}

impl AuthorizationPermission {
    /// Returns `true` when this permission may be assigned at `scope_name`.
    pub fn supports_scope(&self, scope_name: &str) -> bool {
        self.scopes.is_empty() || self.scopes.iter().any(|scope| scope == scope_name)
    }

    /// Returns `true` when this permission covers `action` on `resource`.
    pub fn matches_resource_action(&self, resource: &str, action: AuthorizationAction) -> bool {
        self.resources.iter().any(|candidate| candidate == resource)
            && self.actions.contains(&action)
    }
}

impl AuthorizationTemplate {
    /// Returns `true` when this template may be assigned at `scope_name`.
    pub fn supports_scope(&self, scope_name: &str) -> bool {
        self.scopes.is_empty() || self.scopes.iter().any(|scope| scope == scope_name)
    }
}

impl AuthorizationConditionTrace {
    /// Returns `true` when this trace evaluated to a match.
    pub fn matched(&self) -> bool {
        match self {
            Self::Match { matched, .. }
            | Self::All { matched, .. }
            | Self::Any { matched, .. }
            | Self::Not { matched, .. }
            | Self::Exists { matched, .. } => *matched,
        }
    }

    /// Returns `true` when missing inputs prevented a definitive result.
    pub fn is_indeterminate(&self) -> bool {
        match self {
            Self::Match { indeterminate, .. }
            | Self::All { indeterminate, .. }
            | Self::Any { indeterminate, .. }
            | Self::Not { indeterminate, .. }
            | Self::Exists { indeterminate, .. } => *indeterminate,
        }
    }

    /// Returns `true` if any leaf required a row field missing from the simulation input.
    pub fn has_missing_field(&self) -> bool {
        match self {
            Self::Match { missing_field, .. } => *missing_field,
            Self::All { conditions, .. } | Self::Any { conditions, .. } => {
                conditions.iter().any(Self::has_missing_field)
            }
            Self::Not { condition, .. } => condition.has_missing_field(),
            Self::Exists { conditions, .. } => {
                conditions.iter().any(exists_trace_has_missing_field)
            }
        }
    }

    /// Returns `true` if any leaf required a principal/input source missing from the simulation input.
    pub fn has_missing_source(&self) -> bool {
        match self {
            Self::Match { missing_source, .. } => *missing_source,
            Self::All { conditions, .. } | Self::Any { conditions, .. } => {
                conditions.iter().any(Self::has_missing_source)
            }
            Self::Not { condition, .. } => condition.has_missing_source(),
            Self::Exists { conditions, .. } => {
                conditions.iter().any(exists_trace_has_missing_source)
            }
        }
    }

    /// Returns `true` if any `EXISTS` branch lacked related rows in the simulation input.
    pub fn has_missing_related_rows(&self) -> bool {
        match self {
            Self::Match { .. } => false,
            Self::All { conditions, .. } | Self::Any { conditions, .. } => {
                conditions.iter().any(Self::has_missing_related_rows)
            }
            Self::Not { condition, .. } => condition.has_missing_related_rows(),
            Self::Exists {
                missing_related_rows,
                ..
            } => *missing_related_rows,
        }
    }

    /// Returns `true` if any `EXISTS` branch had related rows missing referenced fields.
    pub fn has_missing_related_fields(&self) -> bool {
        match self {
            Self::Match { .. } => false,
            Self::All { conditions, .. } | Self::Any { conditions, .. } => {
                conditions.iter().any(Self::has_missing_related_fields)
            }
            Self::Not { condition, .. } => condition.has_missing_related_fields(),
            Self::Exists {
                missing_related_fields,
                conditions,
                ..
            } => {
                *missing_related_fields
                    || conditions
                        .iter()
                        .any(exists_trace_has_missing_related_field)
            }
        }
    }
}

pub(super) fn exists_trace_matched(trace: &AuthorizationExistsConditionTrace) -> bool {
    match trace {
        AuthorizationExistsConditionTrace::Match { matched, .. }
        | AuthorizationExistsConditionTrace::CurrentRowField { matched, .. }
        | AuthorizationExistsConditionTrace::All { matched, .. }
        | AuthorizationExistsConditionTrace::Any { matched, .. }
        | AuthorizationExistsConditionTrace::Not { matched, .. } => *matched,
    }
}

pub(super) fn exists_trace_is_indeterminate(trace: &AuthorizationExistsConditionTrace) -> bool {
    match trace {
        AuthorizationExistsConditionTrace::Match { indeterminate, .. }
        | AuthorizationExistsConditionTrace::CurrentRowField { indeterminate, .. }
        | AuthorizationExistsConditionTrace::All { indeterminate, .. }
        | AuthorizationExistsConditionTrace::Any { indeterminate, .. }
        | AuthorizationExistsConditionTrace::Not { indeterminate, .. } => *indeterminate,
    }
}

pub(super) fn exists_trace_has_missing_field(trace: &AuthorizationExistsConditionTrace) -> bool {
    match trace {
        AuthorizationExistsConditionTrace::Match { .. } => false,
        AuthorizationExistsConditionTrace::CurrentRowField {
            missing_row_field, ..
        } => *missing_row_field,
        AuthorizationExistsConditionTrace::All { conditions, .. }
        | AuthorizationExistsConditionTrace::Any { conditions, .. } => {
            conditions.iter().any(exists_trace_has_missing_field)
        }
        AuthorizationExistsConditionTrace::Not { condition, .. } => {
            exists_trace_has_missing_field(condition)
        }
    }
}

pub(super) fn exists_trace_has_missing_source(trace: &AuthorizationExistsConditionTrace) -> bool {
    match trace {
        AuthorizationExistsConditionTrace::Match { missing_source, .. } => *missing_source,
        AuthorizationExistsConditionTrace::CurrentRowField { .. } => false,
        AuthorizationExistsConditionTrace::All { conditions, .. }
        | AuthorizationExistsConditionTrace::Any { conditions, .. } => {
            conditions.iter().any(exists_trace_has_missing_source)
        }
        AuthorizationExistsConditionTrace::Not { condition, .. } => {
            exists_trace_has_missing_source(condition)
        }
    }
}

pub(super) fn exists_trace_has_missing_related_field(
    trace: &AuthorizationExistsConditionTrace,
) -> bool {
    match trace {
        AuthorizationExistsConditionTrace::Match {
            missing_related_field,
            ..
        }
        | AuthorizationExistsConditionTrace::CurrentRowField {
            missing_related_field,
            ..
        } => *missing_related_field,
        AuthorizationExistsConditionTrace::All { conditions, .. }
        | AuthorizationExistsConditionTrace::Any { conditions, .. } => conditions
            .iter()
            .any(exists_trace_has_missing_related_field),
        AuthorizationExistsConditionTrace::Not { condition, .. } => {
            exists_trace_has_missing_related_field(condition)
        }
    }
}

#[derive(Default)]
pub(super) struct ResolvedRuntimeAssignments {
    pub(super) traces: Vec<AuthorizationScopedAssignmentTrace>,
    pub(super) permissions: BTreeSet<String>,
    pub(super) templates: BTreeSet<String>,
}
