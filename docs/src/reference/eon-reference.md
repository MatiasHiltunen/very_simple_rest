# `.eon` Configuration Reference

This document maps the currently supported `.eon` configuration surface in `very_simple_rest` / `vsr`. It is intended to be machine-scannable for AI agents and readable for humans.

Generated with `vsr docs --output <file.md>`.

Current parser guarantees covered here:

- service-level configuration blocks
- resource and field list syntax
- resource and field keyed-map syntax
- shorthand field type syntax in field maps
- current validation rules, defaults, and derived behavior

## Supported Input Shapes

The parser accepts both the original list-based syntax and the newer keyed-map syntax for resources and fields.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources | List&lt;Resource&gt; or Map&lt;ResourceName, Resource&gt; | Required | Yes | List entries or keyed map entries | Resource names must be unique. In map form the key is the canonical resource name. If `name` is also present inside the value, it must match the key. |
| resources[].fields | List&lt;Field&gt; or Map&lt;FieldName, Field \| Type&gt; | Required | Yes | List entries, keyed objects, or shorthand type values | Field names must be unique per resource. In map form the value may be a full field object or just a type such as `title: String`. |
| resources.&lt;resource&gt;.fields.&lt;field&gt; | Field object or scalar type | Shorthand defaults to a non-null, non-id, non-generated field | No | `String`, `I64`, `Bool`, or any other supported field type | Map shorthand is only available for field maps, not list entries. |

```eon
resources: {
    Post: {
        fields: {
            id: { type: I64, id: true }
            title: String
            published: { type: Bool }
        }
    }
}
```

## Top-Level Keys

These keys are read from the service root.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| module | String | The `.eon` file stem, sanitized to a Rust module identifier | No | Any non-empty string | Controls the generated Rust module name. |
| db | Enum | Sqlite | No | Sqlite, Postgres, Mysql | Selects the SQL dialect and resource backend used for generated SQL and handlers. |
| database | Map | Backend-dependent runtime engine defaults | No | See Database Engine and Resilience | Overrides the runtime database engine and can declare backup/replication posture without changing the resource SQL dialect. |
| logging | Map | Enabled with built-in defaults | No | See Logging | Controls the emitted server logger configuration. |
| build | Map | No emitted build-profile overrides | No | See Build | Controls generated release build profile settings and optional local-machine CPU tuning for emitted server projects. |
| runtime | Map | Compression disabled | No | See Runtime | Controls runtime-only behavior such as HTTP compression. |
| authorization | Map | No static authorization contract | No | See Authorization Contract | Declares optional static scopes, permissions, and templates for the compiled authorization model. |
| tls | Map | Disabled unless the block is present | No | See TLS | Any configured TLS field enables HTTPS/Rustls handling in emitted servers. |
| static | Map | No static mounts | No | See Static Mounts | Declares filesystem-backed static directories and SPA mounts. |
| security | Map | All optional features off / empty | No | See Security | Controls request limits, CORS, trusted proxies, auth settings, headers, and rate limits. |
| enums | List&lt;Enum&gt; or Map&lt;EnumName, Enum \| List&lt;String&gt;&gt; | None | No | Named enum definitions | Declares reusable string-enum vocabularies that fields can reference by name. |
| mixins | List&lt;Mixin&gt; or Map&lt;MixinName, Mixin&gt; | None | No | Named local mixin definitions | Declares reusable local field/index bundles that resources can expand with `use`. |
| resources | List or keyed map | None | Yes | Resource definitions | A service must contain at least one resource. |

## Enums

The optional `enums` block declares reusable string-enum vocabularies for field definitions.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| enums.&lt;enum_name&gt;.name | String | Required in list form; implied by the key in map form | Yes in list form | Valid Rust identifier | Enum names must be unique and are referenced from `resources[].fields[].type`. |
| enums.&lt;enum_name&gt;.values | List&lt;String&gt; | Required when the enum exists | Yes | One or more unique string values | Enum values are validated at request time and emitted in OpenAPI schemas and exact-filter parameters. |

## Mixins

The optional `mixins` block declares reusable local field/index bundles. The first slice is intentionally local-only and deterministic: resources expand mixins with `use`, and duplicate fields or indexes after expansion are rejected.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| mixins.&lt;mixin_name&gt;.name | String | Required in list form; implied by the key in map form | Yes in list form | Valid Rust identifier | Mixin names must be unique within the `.eon` file and are referenced from `resources[].use`. |
| mixins.&lt;mixin_name&gt;.fields | List&lt;Field&gt; or Map&lt;FieldName, Field \| Type&gt; | [] | No | Field definitions | Expanded into each resource that references the mixin. Resource-local fields are appended after mixin fields. |
| mixins.&lt;mixin_name&gt;.indexes | List&lt;Index&gt; | [] | No | See Indexes | Expanded into each resource that references the mixin after the mixin fields are added. In the first slice, mixin indexes must reference fields declared by the same mixin. |

## Authorization Contract

The optional `authorization` block declares static scope, permission, template, hybrid-enforcement, and management-surface vocabulary. The scope/permission/template declarations are compiled into the authorization model and available through `vsr authz explain`; request-time behavior changes only when you explicitly enable the generated runtime management API or hybrid enforcement.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| authorization.management_api | Map | Disabled | No | See Authorization Management API | Opt-in generated runtime authorization management routes for modules and emitted servers. |
| authorization.scopes | Map&lt;ScopeName, Scope&gt; | None | No | Keyed scope map | Scope names must be unique valid identifiers. Use this to declare hierarchical authorization scope vocabulary. |
| authorization.permissions | Map&lt;PermissionName, Permission&gt; | None | No | Keyed permission map | Permission names must be unique valid identifiers. Each permission must declare at least one action and one resource. |
| authorization.templates | Map&lt;TemplateName, Template&gt; | None | No | Keyed template map | Template names must be unique valid identifiers. Templates currently reference permissions and scopes only. |
| authorization.hybrid_enforcement | Map | None | No | See Authorization Hybrid Enforcement | Opt-in additive runtime grant checks for generated item-scoped CRUD handlers. |

## Authorization Hybrid Enforcement

Hybrid enforcement lets generated handlers consult runtime scoped grants after static role and row-policy checks fail. `scope_field` still names the canonical scope value source, while `scope_sources` explicitly declares which request shapes may derive scope from it. When `scope_sources` is omitted, current defaults preserve the existing behavior for the configured actions.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| authorization.hybrid_enforcement.resources | Map&lt;ResourceName, HybridResource&gt; | None | No | Keyed resource map | Each entry must reference a declared resource, declared scope, and at least one matching permission action. |
| authorization.hybrid_enforcement.resources.&lt;resource&gt;.scope | String | Required | Yes | Declared scope name such as `Family` | Runtime grants are evaluated against this scope for the configured resource. |
| authorization.hybrid_enforcement.resources.&lt;resource&gt;.scope_field | String | Required | Yes | Declared resource field name such as `family_id` | The generated handler derives the runtime scope value from this row field. |
| authorization.hybrid_enforcement.resources.&lt;resource&gt;.scope_sources | Map | Action-derived defaults | No | See Hybrid Scope Sources | Explicitly declares which request shapes may derive scope from `scope_field`. Omit it to keep the current action-based defaults. |
| authorization.hybrid_enforcement.resources.&lt;resource&gt;.scope_sources.item | Bool | true for `Read`/`Update`/`Delete` | No | true, false | Enables row-derived scope for item routes and created-response fallback. `Update` and `Delete` require this source. |
| authorization.hybrid_enforcement.resources.&lt;resource&gt;.scope_sources.collection_filter | Bool | true for `Read` | No | true, false | Enables top-level collection `Read` when the request includes an exact `filter_&lt;scope_field&gt;` value. |
| authorization.hybrid_enforcement.resources.&lt;resource&gt;.scope_sources.nested_parent | Bool | true for `Read` | No | true, false | Enables nested collection `Read` when the nested parent filter targets `scope_field`. |
| authorization.hybrid_enforcement.resources.&lt;resource&gt;.scope_sources.create_payload | Bool | true for `Create` | No | true, false | Enables the create-payload fallback for claim-controlled `policies.create` scope fields. `Create` requires this source. |
| authorization.hybrid_enforcement.resources.&lt;resource&gt;.actions | [Action] | Required | Yes | Create, Read, Update, Delete | `Read`, `Update`, and `Delete` require matching static row policies to supplement. `Create` is allowed only when `scope_field` is already claim-controlled by `policies.create`. |

## Authorization Management API

When enabled, generated modules and emitted servers automatically mount the runtime authorization management endpoints under the configured path.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| authorization.management_api.enabled | Bool | true when the block exists; otherwise disabled | No | true, false | Controls whether generated `configure(...)` mounts the runtime authorization management routes automatically. |
| authorization.management_api.mount | String | `/authz/runtime` | No | Absolute route path such as `/authz/runtime` or `/ops/authz` | Must start with `/`. Trailing `/` is normalized away. The mounted endpoints are `&lt;mount&gt;/evaluate`, `&lt;mount&gt;/assignment-events`, `&lt;mount&gt;/assignments`, `&lt;mount&gt;/assignments/{id}`, `&lt;mount&gt;/assignments/{id}/revoke`, and `&lt;mount&gt;/assignments/{id}/renew`. |

## Authorization Scopes

Scopes define named authorization boundaries and optional parent relationships.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| authorization.scopes.&lt;scope_name&gt;.description | String | None | No | Any non-empty string | Optional human-readable description for tooling and docs. |
| authorization.scopes.&lt;scope_name&gt;.parent | String | None | No | Another declared scope name | Parent scopes must exist and cannot form cycles. |

## Authorization Permissions

Permissions declare which resource actions belong to a named permission.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| authorization.permissions.&lt;permission_name&gt;.description | String | None | No | Any non-empty string | Optional human-readable description for tooling and docs. |
| authorization.permissions.&lt;permission_name&gt;.actions | [Action] | Required when the permission exists | Yes | Read, Create, Update, Delete | At least one action is required. |
| authorization.permissions.&lt;permission_name&gt;.resources | [String] | Required when the permission exists | Yes | Declared resource names such as `Post` or `ScopedDoc` | At least one resource is required. References must match declared `.eon` resources. |
| authorization.permissions.&lt;permission_name&gt;.scopes | [String] | None | No | Declared scope names | Optional static scope hints for future runtime-managed authorization layers. |

## Authorization Templates

Templates group permissions and optional scopes into reusable named bundles.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| authorization.templates.&lt;template_name&gt;.description | String | None | No | Any non-empty string | Optional human-readable description for tooling and docs. |
| authorization.templates.&lt;template_name&gt;.permissions | [String] | Required when the template exists | Yes | Declared permission names | At least one permission is required. |
| authorization.templates.&lt;template_name&gt;.scopes | [String] | None | No | Declared scope names | Optional static scope hints attached to the template. |

```eon
authorization: {
    management_api: {
        mount: "/ops/authz"
    }
    scopes: {
        Family: {
            description: "Family tenancy scope"
        }
        Household: {
            parent: "Family"
        }
    }
    permissions: {
        FamilyRead: {
            actions: ["Read"]
            resources: ["ScopedDoc"]
            scopes: ["Family"]
        }
    }
    templates: {
        FamilyMember: {
            permissions: ["FamilyRead"]
            scopes: ["Family"]
        }
    }
}
```

## Resource Keys

Each resource describes one generated REST model and its CRUD surface.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].name | String | Required in list form; implied by the key in map form | Yes in list form | Any name that can sanitize to a Rust struct identifier | The generated Rust struct uses UpperCamelCase. Duplicate names are rejected after sanitization. |
| resources[].table | String | The snake_case form of `name` | No | Valid SQL identifier | Controls the SQL table name and API path segment. |
| resources[].api_name | String | The resolved table name | No | Valid API path segment | Overrides the public collection/item route segment without changing the storage table name. |
| resources[].id_field | String | `id` | No | Field name | The named field must exist on the resource. |
| resources[].roles | Map | No role checks | No | See Resource Roles | Declares coarse role gates for read/create/update/delete. |
| resources[].policies | Map | `admin_bypass = true`; no row policies | No | See Row Policies | Declares row-level filters and assignments using `user.id` or `claim.&lt;name&gt;` sources. |
| resources[].list | Map | `count_endpoint = true`; no custom limit caps or `__in` filters | No | See List Settings | Controls generated list endpoint defaults, hard caps, count endpoint generation, and opt-in multi-value filters. |
| resources[].api | Map | No API projection or response contexts | No | See Resource API | Separates the public API field surface from storage fields and can define named response contexts. |
| resources[].use | List&lt;String&gt; | [] | No | Declared mixin names | Expands the listed local mixins into the resource before normal field/index validation. Using the same mixin more than once is rejected. |
| resources[].indexes | List&lt;Index&gt; | No explicit indexes | No | See Indexes | Declares explicit single-field or composite indexes in addition to the automatic relation and policy-derived index hints. |
| resources[].many_to_many | List&lt;ManyToMany&gt; | No declared many-to-many routes | No | See Many-to-Many | Declares read-side collection routes over an explicit join resource without changing the underlying storage schema. |
| resources[].actions | List&lt;Action&gt; | No declared custom actions | No | See Resource Actions | Declares additional resource-scoped routes. The current slice supports item-scoped `POST` actions with declarative `UpdateFields` or `DeleteResource` behaviors. |
| resources[].on_create | List&lt;LifecycleHook&gt; | [] | No | See Lifecycle Hooks | Declares transactional counter side effects (`Increment` / `Decrement`) executed inside the same database transaction as `POST` creation. |
| resources[].on_delete | List&lt;LifecycleHook&gt; | [] | No | See Lifecycle Hooks | Declares transactional counter side effects (`Increment` / `Decrement`) executed inside the same database transaction as `DELETE` or a `DeleteResource` action when a row is actually deleted. |
| resources[].fields | List or keyed map | None | Yes | Field definitions | Each resource must define its fields explicitly. |

## Resource API

The optional `api` block lets a resource expose a different public field surface from its storage fields, add response-only computed fields, and declare named response contexts over that public surface.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].api.fields | List&lt;ApiFieldProjection&gt; or Map&lt;ApiFieldName, String \| ApiFieldProjection&gt; | Expose every field by its storage name | No | Projection definitions | When present, only the declared API fields are exposed. Storage-backed entries map one API field name to one storage field via `from`, while computed entries use `template` to interpolate already-exposed scalar API fields at response time. |
| resources[].api.default_context | String | No default context; responses use the full projected API field set | No | Configured context name | When set, list/get/create responses default to that named context unless a `context` query parameter overrides it. |
| resources[].api.contexts | List&lt;ResponseContext&gt; or Map&lt;ContextName, ResponseContext \| List&lt;String&gt;&gt; | No named response contexts | No | Named context definitions | Each context is a subset of exposed API field names. Generated handlers and native `vsr serve` apply the selected context at response serialization time. |

## Computed API Fields

Computed and augmented API fields are response-only fields declared inside `resources[].api.fields`. They are not writable, sortable, or filterable, and they do not affect migrations. Secondary read augmentations (`aggregate`, `exists`, `embed`) run as batched queries (zero N+1), honor the target resource's read access and row policies, and are skipped completely when excluded by an active response context.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].api.fields[].from | String | None | No | Storage field name | Maps one public API field name to one storage field. Exactly one of `from`, `template`, `aggregate`, `exists`, or `embed` must be set. |
| resources[].api.fields[].template | String | None | No | Template string like `/posts/{slug}` | Interpolates already-exposed scalar API fields by name. If any referenced field is nullable and resolves to `null`, the computed field becomes `null`. |
| resources[].api.fields[].aggregate | { from, op, where } | None | No | `from`: resource name/table; `op`: `Count`; `where`: map with one `"$id"` join binding plus optional scalar literals, `"$user.id"`, or `"$claim.&lt;name&gt;"` | Computes a batched `COUNT(*)` per parent row (`integer` / `int64` in OpenAPI). Returns `0` when no rows match or the target read policy denies access. |
| resources[].api.fields[].exists | { from, where } | None | No | `from`: resource name/table; `where`: map with one `"$id"` join binding plus optional scalar literals, `"$user.id"`, or `"$claim.&lt;name&gt;"` | Computes a batched boolean per parent row (`boolean` in OpenAPI), such as `viewer_has_upvoted`. Returns `false` for anonymous callers when `where` references `"$user.id"` or a missing `"$claim.&lt;name&gt;"`. |
| resources[].api.fields[].embed | { from, where, sort?, limit? } | None | No | `from`: resource name/table; `where`: map with `"$id"` binding; `sort`: `{ by, order?: Asc \| Desc }`; `limit`: `1..=500` (default `50`) | Embeds a single-level sorted, capped array of target resource objects (`array` of `$ref` in OpenAPI) using one batched query per response. Pair with `api.contexts` (for example `card` vs `detail`) so list endpoints skip embedding when not requested. |

## Response Contexts

Response contexts are named subsets of already-exposed API fields. They currently affect list/get/create response bodies and can be selected with `?context=<name>`.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].api.contexts[].name | String | Required in list form; implied by the key in map form | Yes in list form | Valid API identifier | Context names must be unique per resource and are exposed through OpenAPI as the `context` query parameter enum. |
| resources[].api.contexts[].fields | List&lt;String&gt; | [] | No | Exposed API field names | Every listed field must already be exposed on the resource API surface, either directly or through `api.fields` projection. |

## Resource Access

Resource access controls whether reads stay legacy/inferred, become explicitly public, or require any authenticated user even without a role, and whether creates allow anonymous ingestion.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].access.read | String | `inferred` | No | `inferred`, `public`, or `authenticated` | Use `public` for anonymous reads and `authenticated` to require a valid user token/session without a specific role. `public` cannot be combined with `roles.read` or `user.*` / `claim.*` read row policies. |
| resources[].access.create | String | `authenticated` | No | `authenticated` or `public` | Use `public` for anonymous writes (for example telemetry or contact forms). Optional credentials are still extracted when present so `value_or_null` create assignments can stamp authenticated identity. `public` cannot be combined with `roles.create`, required (`value`) create assignments, or `user.*` / `claim.*` create `require` policies. |

## Resource Roles

Role checks are string comparisons against the authenticated user's role list. The literal JWT role string `"admin"` is reserved as a super-role and satisfies every `roles.<action>` gate, even when the configured role is a different business role.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].roles.read | String | None | No | Role name | When set, reads require the named role. `"admin"` also passes this gate. |
| resources[].roles.create | String | Falls back to `roles.update` when `create` is omitted and `update` is set | No | Role name | Write-role compatibility with the original shorthand is preserved. `"admin"` also passes this gate. |
| resources[].roles.update | String | None | No | Role name | When set, updates require the named role. `"admin"` also passes this gate. |
| resources[].roles.delete | String | None | No | Role name | When set, deletes require the named role. `"admin"` also passes this gate. |

## List Settings

List settings tune generated list endpoint defaults, count endpoint generation, and explicitly allowed multi-value filters. List endpoints accept `limit=0` as a supported count-only list request: the response keeps the normal pagination envelope, returns `items: []`, and sets `total` to the number of matching rows. Use `/count` when you only need `{ "count": N }`.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].list.default_limit | u32 | None | No | Positive integer | Must be greater than 0. If both limits are set, `default_limit &lt;= max_limit`. |
| resources[].list.max_limit | u32 | None | No | Positive integer | Must be greater than 0. |
| resources[].list.filterable_in | List&lt;String&gt; | [] | No | Exposed exact-filter field names | Enables `filter_&lt;field&gt;__in=...` for the listed API-exposed storage fields. Each field must already support exact filters. Values are comma-separated and use the same coercion rules as `filter_&lt;field&gt;`. |
| resources[].list.count_endpoint | Bool | true | No | true, false | When true, generates `GET /api/&lt;resource&gt;/count`, returning `{ "count": N }` with the same filter and read-policy semantics as the list endpoint. |

## Indexes

Resources can declare explicit indexes, while generated migrations and live-schema checks still infer additional non-unique indexes from relations and row-policy fields.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].indexes[].fields | List&lt;String&gt; | Required when the index exists | Yes | One or more storage field names | Field names reference storage columns, not API projection aliases. Composite indexes preserve the configured field order. |
| resources[].indexes[].unique | Bool | false | No | true, false | When true, generated migrations emit `CREATE UNIQUE INDEX ...` for the configured field list. |

## Many-to-Many

Many-to-many definitions currently describe read-side nested collection routes over an explicit join resource. The join table is still modeled as a normal resource with two FK fields; `many_to_many` adds the higher-level route metadata.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].many_to_many[].name | String | Required | Yes | Valid API path segment | Becomes the trailing nested route segment, for example `/{parent}/{id}/{name}`. |
| resources[].many_to_many[].target | String | Required | Yes | Existing resource name or table name | Names the target resource returned by the nested collection route. |
| resources[].many_to_many[].through | String | Required | Yes | Existing join resource name or table name | Names the explicit join resource that connects the source and target resources. |
| resources[].many_to_many[].source_field | String | Required | Yes | Join resource field name | The named join field must declare a relation back to the source resource ID field. |
| resources[].many_to_many[].target_field | String | Required | Yes | Join resource field name | The named join field must declare a relation to the target resource ID field. |

## Resource Actions

Resource actions declare extra resource-scoped routes beyond CRUD. The current executable slice is intentionally narrow: item-scoped `POST` routes with declarative `UpdateFields` or `DeleteResource` behaviors that reuse the normal CRUD auth and row-policy semantics.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].actions[].name | String | Required | Yes | Valid API identifier | Must be unique per resource. The name is used as the default path segment when `path` is omitted. |
| resources[].actions[].path | String | Defaults to `name` | No | Valid API path segment | Becomes the trailing route segment for item actions, for example `/{resource}/{id}/{path}`. |
| resources[].actions[].target | Enum | Item | No | Item | Only item-scoped actions are supported in the first slice. |
| resources[].actions[].method | Enum | POST | No | POST | Only `POST` is supported in the first slice. |
| resources[].actions[].behavior.kind | Enum | Required | Yes | UpdateFields, DeleteResource | Selects the built-in declarative action behavior. |
| resources[].actions[].behavior.set | Map&lt;String, Scalar \| { input: String }&gt; | None | Yes for `UpdateFields` | Storage field names mapped to fixed scalar values or named request-body inputs | Field names reference storage fields, not API projection aliases. The current slice only supports scalar assignment targets, rejects IDs, generated fields, and policy-controlled fields, and applies the normal field transforms and validation rules to fixed values and input-backed assignments alike. Input names become JSON request-body properties for the action route. `DeleteResource` does not accept `behavior.set`. |

## Lifecycle Hooks

The optional `on_create` and `on_delete` blocks declare transactional counter side effects on a target resource. Hooks execute inside the same database transaction as the triggering `INSERT` or `DELETE` (including custom `DeleteResource` actions). Failed inserts roll back without firing hooks, concurrent deletes only fire hooks when `rows_affected > 0`, and `Decrement` clamps at `0`.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].on_create[].target / on_delete[].target | String | Required | Yes | Resource struct name or table name | Target resource whose integer counter field will be updated. |
| resources[].on_create[].target_id_field / on_delete[].target_id_field | String | Required | Yes | Integer storage field name on the source resource | Holds the target resource's primary key. If the field is nullable and `NULL` on the triggering row, the hook is skipped. |
| resources[].on_create[].when / on_delete[].when | Map&lt;String, String \| I64 \| Bool&gt; | {} | No | Storage field names mapped to scalar equality literals | Optional equality guards evaluated against the created or deleted row. Enum values are validated statically against the field's declared enum variants. |
| resources[].on_create[].action / on_delete[].action | Enum | Required | Yes | `Increment`, `Decrement` | Counter update operation. `Decrement` clamps at `0` so counters never underflow below zero. |
| resources[].on_create[].field / on_delete[].field | String | Required | Yes | Non-generated integer storage field name on `target` | Target integer counter column (`I32` or `I64`). Cannot be the target's primary key or a generated field. |
| resources[].on_create[].by / on_delete[].by | I64 | 1 | No | Positive integer (`&gt;= 1`) | Positive delta added or subtracted by `action`. |

## Row Policies

Row policies support both the newer explicit form and older owner/set-owner shorthands. `read`, `update`, and `delete` accept a single filter, an array that implies `all_of`, or an explicit boolean group with `all_of`, `any_of`, `not`, and `exists`. `create` supports the legacy flat assignment list and an object form with `assign` plus `require`.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].policies.admin_bypass | Bool | true | No | true, false | When true, users whose JWT roles include the literal string `"admin"` bypass the configured row-level policies. |
| resources[].policies.read | PolicyFilter, [PolicyFilter], PolicyGroup | None | No | `field=user.id`, `field=claim.&lt;name&gt;`, `{ field, equals }`, `{ field, is_null: true }`, `{ field, is_not_null: true }`, `Owner:field`, `{ all_of: [...] }`, `{ any_of: [...] }`, `{ not: ... }`, `{ exists: { resource, where } }` | Filters read queries. Arrays imply `all_of`. `exists.where` accepts either leaf comparisons or nested `all_of` / `any_of` / `not` groups; list entries still imply `all_of`. `is_null` and `is_not_null` require a nullable field. `SetOwner` syntax is rejected here. |
| resources[].policies.create | PolicyAssignment, [PolicyAssignment], { assign, require } | None | No | `field=user.id`, `field=claim.&lt;name&gt;`, `{ field, value }`, `{ field, value_or_null }`, `SetOwner:field`, `{ assign: [...], require: PolicyFilter \| [PolicyFilter] \| PolicyGroup }` | Assigns values during create operations and can also enforce preconditions before insert. `{ field, value_or_null }` stamps the resolved `user.id` or `claim.&lt;name&gt;` when present and writes `NULL` otherwise (target field must be nullable). `require` uses the same boolean filter tree as `read` / `update` / `delete`, plus `input.&lt;field&gt;` sources for the proposed create payload. `Owner` syntax is rejected here. |
| resources[].policies.update | PolicyFilter, [PolicyFilter], PolicyGroup | None | No | `field=user.id`, `field=claim.&lt;name&gt;`, `{ field, equals }`, `{ field, is_null: true }`, `{ field, is_not_null: true }`, `Owner:field`, `{ all_of: [...] }`, `{ any_of: [...] }`, `{ not: ... }`, `{ exists: { resource, where } }` | Filters update queries. Arrays imply `all_of`. `is_null` and `is_not_null` require a nullable field. |
| resources[].policies.delete | PolicyFilter, [PolicyFilter], PolicyGroup | None | No | `field=user.id`, `field=claim.&lt;name&gt;`, `{ field, equals }`, `{ field, is_null: true }`, `{ field, is_not_null: true }`, `Owner:field`, `{ all_of: [...] }`, `{ any_of: [...] }`, `{ not: ... }`, `{ exists: { resource, where } }` | Filters delete queries. Arrays imply `all_of`. `is_null` and `is_not_null` require a nullable field. |

```eon
policies: {
    admin_bypass: true
    read: {
        any_of: [
            "owner_id=user.id"
            { field: "archived_at", is_null: true }
            {
                all_of: [
                    "tenant_id=claim.tenant_id"
                    { not: "blocked_user_id=user.id" }
                ]
            }
        ]
    }
    create: [
        "owner_id=user.id"
        { field: "tenant_id", value: "claim.tenant_id" }
    ]
    update: {
        any_of: [
            "owner_id=user.id"
            { field: "archived_at", is_not_null: true }
        ]
    }
    delete: "Owner:owner_id"
}
```

```eon
create: {
    assign: [
        "created_by_user_id=user.id"
    ]
    require: {
        exists: {
            resource: "Family"
            where: [
                { field: "id", equals: "input.family_id" }
                "owner_user_id=user.id"
            ]
        }
    }
}
```

The first relation-aware filter form is `exists`, which targets another declared resource and correlates it with the current row. Leaf `where` entries can be equality checks, current-row field correlations, `input.<field>` comparisons for `create.require`, or nullable `is_null` / `is_not_null` checks:

```eon
read: {
    exists: {
        resource: "FamilyMember"
        where: [
            { field: "family_id", equals_field: "family_id" }
            {
                any_of: [
                    "user_id=user.id"
                    "delegate_user_id=user.id"
                ]
            }
        ]
    }
}
```

Generated migrations and live-schema checks also treat row-policy fields as index hints. That includes direct policy-controlled fields on the current resource and target-resource fields referenced by `exists` conditions.

## Field Keys

Field configuration controls generated Rust types, SQL columns, validations, and relations.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].fields[].name | String | Required in list form; implied by the key in map form | Yes in list form | Valid Rust identifier | Duplicate field names are rejected per resource. |
| resources[].fields[].type | Enum or raw Rust type string | None | Yes | See Field Types | Supported built-in field type keywords and declared enum names are listed below. Other raw Rust types are parsed with `syn` and inferred to SQL best-effort. |
| resources[].fields[].items | Built-in field type keyword | None | Yes when `type = List` | See Field Types | Required for `List` fields. The current first version accepts built-in item types only and stores the resulting list as JSON text. |
| resources[].fields[].fields | List&lt;Field&gt; or Map&lt;FieldName, Field \| Type&gt; | None | Yes when `type = Object` | Nested field definitions | Required for `Object` fields. Nested fields currently support scalar, JSON, nested `Object`, and `List` child shapes and are stored together as a JSON object encoded in text. |
| resources[].fields[].nullable | Bool | false | No | true, false | Wraps the generated Rust field type in `Option&lt;T&gt;`. `generated` fields are also emitted as optional even when `nullable` is false. |
| resources[].fields[].id | Bool | false, but the field matching `id_field` is treated as the ID | No | true, false | Primary key semantics are inferred when the field name matches the resource `id_field`. |
| resources[].fields[].unique | Bool | false | No | true, false | Declares a unique single-column index for supported scalar storage fields. Typed `Object`, `List`, and JSON fields do not support `unique`. |
| resources[].fields[].transforms | List&lt;Enum&gt; | [] | No | Trim, Lowercase, CollapseWhitespace, Slugify | Applies built-in write-time normalization on create and update before validation and persistence. This currently supports text and enum-backed text fields only, including nested text fields inside typed `Object` values. `Slugify` is limited to non-enum text fields. |
| resources[].fields[].generated | Enum | Auto-inferred from the field name and ID role when omitted | No | None, AutoIncrement, CreatedAt, UpdatedAt | If omitted, IDs become `AutoIncrement`, `created_at` becomes `CreatedAt`, and `updated_at` becomes `UpdatedAt`. |
| resources[].fields[].relation | Map | None | No | See Relations | Declares a foreign-key style relationship and optional nested route generation. |
| resources[].fields[].garde | Map | None | No | See Field Validation | Validation is supported for text, integer, real, optional, and list fields where the selected garde rules apply. |

## Relations

Relations annotate fields that reference another table.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].fields[].relation.references | String | None | Yes | `table.field` | Must be exactly one table name and one field name, both valid SQL identifiers. |
| resources[].fields[].relation.on_delete | Enum | None | No | Cascade, Restrict, SetNull, NoAction | Accepted case-insensitive aliases include `set_null`, `set-null`, `no_action`, and `no-action`. `SetNull` requires the field to be nullable. |
| resources[].fields[].relation.nested_route | Bool | false | No | true, false | Enables the generated nested-route behavior for this relation. |

## Field Validation

Validation is checked at compile time and only certain combinations are allowed.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].fields[].garde.length.min | usize | None | No | Non-negative integer | Minimum length for string or list fields. Use `mode: Chars` for character-count string semantics. |
| resources[].fields[].garde.length.max | usize | None | No | Non-negative integer | Maximum length for string or list fields. |
| resources[].fields[].garde.length.equal | usize | None | No | Non-negative integer | Exact length for string or list fields. Cannot be combined with `min`/`max`. |
| resources[].fields[].garde.length.mode | string | None | No | `Simple`, `Bytes`, `Chars`, `Graphemes`, `Utf16` | Length measurement mode. List fields only support `Simple`. |
| resources[].fields[].garde.range.min | i64 or f64 | None | No | Integer or float literal | Minimum numeric value for integer and real fields. |
| resources[].fields[].garde.range.max | i64 or f64 | None | No | Integer or float literal | Maximum numeric value for integer and real fields. |
| resources[].fields[].garde.range.equal | i64 or f64 | None | No | Integer or float literal | Exact numeric value. Cannot be combined with `min`/`max`. |

## Write-Time Transforms

Write-time transforms normalize request payload values on create and update before validation, policy-driven create requirements, and persistence. They do not change query filter semantics directly; they change the stored value.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| resources[].fields[].transforms[] | Enum | None | No | Trim, Lowercase, CollapseWhitespace, Slugify | `Trim` removes leading and trailing Unicode whitespace. `Lowercase` applies Rust string lowercasing. `CollapseWhitespace` collapses all whitespace runs to a single ASCII space. `Slugify` converts non-alphanumeric separators into `-`, lowercases letters, and trims separators from the ends. `Slugify` currently supports non-enum text fields only. |

## Static Mounts

Static mounts are resolved relative to the `.eon` file and must stay inside the service directory.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| static.mounts | List&lt;Mount&gt; | No static mounts | No | Mount objects | Duplicate mount paths are rejected. |
| static.mounts[].mount | String | None | Yes | Absolute URL path beginning with `/` | Cannot conflict with `/api`, `/auth`, `/docs`, or `/openapi.json`. Trailing slashes are normalized except for `/`. |
| static.mounts[].dir | String | None | Yes | Relative directory path | Must resolve under the service root and point to an existing directory. |
| static.mounts[].mode | Enum | Directory | No | Directory, Spa | Case-insensitive parsing is supported. `Spa` auto-defaults `index_file` and `fallback_file` to `index.html`. |
| static.mounts[].index_file | String | None for `Directory`; `index.html` for `Spa` | No | Relative file path | Resolved under the mount directory and must point to an existing file. |
| static.mounts[].fallback_file | String | None for `Directory`; `index.html` for `Spa` | No | Relative file path | Only used for SPA fallback behavior. |
| static.mounts[].cache | Enum | Revalidate | No | NoStore, Revalidate, Immutable | Accepted aliases include `no_store` and `no-store`. |

## Storage

The optional `storage` block declares named object-storage backends, public read-only mounts, upload endpoints, and a local S3-compatible dev surface. The current runtime supports a local filesystem backend, backed internally by the shared storage runtime, can expose those objects under explicit public URL prefixes, can accept multipart uploads into declared backends, and can mount a narrow path-style S3-compatible API for local workflows without external software.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| storage.backends | List&lt;Backend&gt; | No storage backends | No | Backend objects | Backend names must be unique. |
| storage.backends[].name | String | None | Yes | Backend name | Referenced by `storage.public_mounts[].backend`. |
| storage.backends[].kind | Enum | None | Yes | Local | The current implementation supports `Local` only. |
| storage.backends[].dir | String | None | Yes | Relative directory path | Resolved relative to the `.eon` file. Unlike static mounts, the directory does not need to exist yet; the runtime creates it when the backend initializes. |
| storage.public_mounts | List&lt;PublicMount&gt; | No public storage mounts | No | Public mount objects | Duplicate mount paths are rejected, and exact collisions with static mounts are rejected too. |
| storage.public_mounts[].mount | String | None | Yes | Absolute URL path beginning with `/` | Cannot conflict with `/api`, `/auth`, `/docs`, or `/openapi.json`. |
| storage.public_mounts[].backend | String | None | Yes | Declared backend name | Must reference one of `storage.backends[].name`. |
| storage.public_mounts[].prefix | String | Empty prefix | No | Relative object key prefix | Prepends a logical key prefix inside the selected backend before mapping requests to objects. |
| storage.public_mounts[].public_keys_view | String | None | No | SQL view name | The view's `object_key` column lists the files visitors may download. Each download checks current visibility. |
| storage.public_mounts[].cache | Enum | Revalidate | No | NoStore, Revalidate, Immutable | Uses the same cache semantics as static mounts. |
| storage.uploads | List&lt;Upload&gt; | No upload endpoints | No | Upload endpoint objects | Upload paths live under `/api` and cannot collide with resource route segments or the built-in `/api/auth` namespace. |
| storage.uploads[].name | String | None | Yes | Upload endpoint name | Used for docs/OpenAPI metadata and must be unique. |
| storage.uploads[].path | String | None | Yes | Relative API path segment | Mounted as `POST /api/&lt;path&gt;` and must stay within the API scope. |
| storage.uploads[].backend | String | None | Yes | Declared backend name | Must reference one of `storage.backends[].name`. |
| storage.uploads[].prefix | String | Empty prefix | No | Relative object key prefix | Prepends a logical key prefix before writing uploaded objects into the backend. |
| storage.uploads[].max_bytes | Integer | 26214400 | No | Positive integer | Maximum accepted multipart file size in bytes. |
| storage.uploads[].require_auth | Bool | true | No | true, false | When `true`, the upload route requires a valid bearer token even if no roles are listed. |
| storage.uploads[].roles | List&lt;String&gt; | No role restriction | No | Role names | If present, the authenticated user must have at least one matching role. |
| storage.uploads[].object_references_view | String | None | No | SQL view name | With authenticated upload roles, permits GET of referenced keys and DELETE of unused keys under the upload prefix at `/api/<path>/<key>`. The view exposes an `object_key` column. |
| storage.s3_compat | Object | Disabled | No | S3-compatible local mount config | Mounts a narrow path-style S3-compatible surface for local development only. The current slice does not validate AWS signatures; clients should use a custom endpoint URL and path-style access. |
| storage.s3_compat.mount | String | "/_s3" | No | Absolute URL path beginning with `/` | Mounted outside `/api` so S3-style bucket paths stay clean. Cannot conflict with static mounts, storage public mounts, `/api`, `/auth`, `/docs`, or `/openapi.json`. |
| storage.s3_compat.buckets | List&lt;S3Bucket&gt; | No S3-compatible buckets | No | Bucket objects | Bucket names must be unique within the local S3-compatible surface. |
| storage.s3_compat.buckets[].name | String | None | Yes | Bucket name | Used in path-style URLs like `/_s3/&lt;bucket&gt;/&lt;key&gt;`. |
| storage.s3_compat.buckets[].backend | String | None | Yes | Declared backend name | Must reference one of `storage.backends[].name`. |
| storage.s3_compat.buckets[].prefix | String | Empty prefix | No | Relative object key prefix | Prepends a logical key prefix inside the selected backend before bucket paths are resolved. |

## Secret References

Typed secret refs let `.eon` declare where a secret should come from without hard-wiring the runtime to plain environment variables. Prefer the typed form for new configs; legacy `*_env` fields still parse for compatibility.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| &lt;secret&gt;.env | String | None | Exactly one variant is required | Environment variable name | Reads the secret from that exact environment variable only. |
| &lt;secret&gt;.env_or_file | String | None | Exactly one variant is required | Environment variable name | Reads from `&lt;VAR&gt;` or `&lt;VAR&gt;_FILE`. This is the preferred general-purpose runtime form. |
| &lt;secret&gt;.systemd_credential | String | None | Exactly one variant is required | Credential id | Reads from `/run/credentials/&lt;id&gt;` for systemd-style secret delivery. |
| &lt;secret&gt;.external.provider | String | None | Required when using `external` | Provider slug | Declares an external secret-manager contract. Direct runtime resolution is not implemented yet. |
| &lt;secret&gt;.external.locator | String | None | Required when using `external` | Provider-specific secret locator | Stores the provider-specific secret path, name, or locator. |

```eon
security: {
    auth: {
        jwt_secret: { env_or_file: "JWT_SECRET" }
        email: {
            from_email: "noreply@example.com"
            provider: {
                kind: Resend
                api_key: { systemd_credential: "resend_api_key" }
            }
        }
    }
}

database: {
    engine: {
        kind: TursoLocal
        path: "var/data/app.db"
        encryption_key: { env_or_file: "TURSO_ENCRYPTION_KEY" }
    }
}
```

## Database Engine

The top-level `db` controls SQL generation. `database.engine` controls the runtime connection strategy.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| database.engine.kind | Enum | If omitted: `TursoLocal` for `db: Sqlite`; `Sqlx` for `db: Postgres\|Mysql` | No | Sqlx, TursoLocal | Accepted aliases include `turso_local` and `turso-local`. `TursoLocal` requires `db: Sqlite`. |
| database.engine.path | String | For the implicit SQLite runtime engine: `var/data/&lt;module&gt;.db` | Required for explicit `kind = TursoLocal` | Relative path, absolute path, or `:memory:` | The `vsr` runtime resolves relative paths against the service or bundle base directory. |
| database.engine.encryption_key | SecretRef | For the implicit SQLite runtime engine: `{ env_or_file: "TURSO_ENCRYPTION_KEY" }` | No | See Secret References | Used only by `TursoLocal`. Prefer `{ env_or_file: "..." }` for runtime-managed file/env secret delivery. |
| database.engine.encryption_key_env | String (legacy) | None | No | Environment variable name | Backward-compatible shorthand for `database.engine.encryption_key: { env_or_file: "..." }`. |

## Database Resilience

The optional `database.resilience` block declares backup, restore-verification, and replication intent. `vsr` can already render plans, run doctor checks, and move local backup artifacts to S3-compatible storage from this contract, but generated servers do not yet enforce replica-aware runtime behavior automatically.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| database.resilience.profile | Enum | SingleNode when the block exists and `profile` is omitted | No | SingleNode, Pitr, Ha | Use this to describe the intended recovery posture without embedding deployment-specific schedules. |
| database.resilience.backup | Map | None | No | See Database Backup | Declares the intended backup mode, target, restore-verification, and retention posture. |
| database.resilience.replication | Map | None | No | See Database Replication | Declares the intended replica topology and explicit read-routing posture. |

## Database Backup

Backup settings describe the intended durability posture. They do not schedule jobs directly.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| database.resilience.backup.required | Bool | true when the backup block exists | No | true, false | Use `false` only when you are documenting a non-critical or externally-managed case explicitly. |
| database.resilience.backup.mode | Enum | By profile/backend: `Pitr` for `profile = Pitr`; otherwise `Snapshot` for SQLite and `Logical` for Postgres/MySQL | No | Snapshot, Logical, Physical, Pitr | SQLite/TursoLocal services can already create local snapshot artifacts from this contract. Postgres/MySQL execution is still planning-oriented. |
| database.resilience.backup.target | Enum | Local | No | Local, S3, Gcs, AzureBlob, Custom | Describes the expected backup destination family. Credentials remain environment-specific. |
| database.resilience.backup.verify_restore | Bool | false | No | true, false | Marks restore verification as part of the required operational posture. |
| database.resilience.backup.max_age | String | None | No | Any non-empty duration-like string such as `24h` | Currently stored as text for planning/doctor output; strict duration parsing is follow-up work. |
| database.resilience.backup.encryption_key | SecretRef | None | No | See Secret References | Documents the expected backup encryption or key-unwrapping secret binding. |
| database.resilience.backup.encryption_key_env | String (legacy) | None | No | Environment variable name | Backward-compatible shorthand for `database.resilience.backup.encryption_key: { env_or_file: "..." }`. |
| database.resilience.backup.retention.daily | u32 | None | No | Positive integer | Optional daily retention target. |
| database.resilience.backup.retention.weekly | u32 | None | No | Positive integer | Optional weekly retention target. |
| database.resilience.backup.retention.monthly | u32 | None | No | Positive integer | Optional monthly retention target. |

## Database Replication

Replication settings declare explicit primary/read topology intent. Generated servers do not yet auto-route reads based on this block.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| database.resilience.replication.mode | Enum | Required when the replication block exists | Yes when the block exists | None, ReadReplica, HotStandby, ManagedExternal | TursoLocal currently rejects replication contracts. `ManagedExternal` is meant for provider-managed replica setups. |
| database.resilience.replication.read_routing | Enum | Off | No | Off, Explicit | Only `Explicit` is planned for the first runtime read-routing phase. |
| database.resilience.replication.read_url | SecretRef | None | Required when `read_routing = Explicit` | See Secret References | Documents the expected explicit read-replica connection string binding. |
| database.resilience.replication.read_url_env | String (legacy) | None | No | Environment variable name | Backward-compatible shorthand for `database.resilience.replication.read_url: { env_or_file: "..." }`. |
| database.resilience.replication.max_lag | String | None | No | Any non-empty duration-like string such as `30s` | Currently stored as text for planning/doctor output. |
| database.resilience.replication.replicas_expected | u32 | None | No | Positive integer | Documents the expected minimum replica count for validation tooling. |

## Logging

Logging settings are carried into emitted servers and generated projects.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| logging.filter_env | String | RUST_LOG | No | Environment variable name | Used with `env_logger::Env::filter_or`. |
| logging.default_filter | String | info | No | Any env_logger filter string | Fallback when the filter env var is absent. |
| logging.timestamp | Enum | Seconds | No | None, Seconds, Millis, Micros, Nanos | Aliases such as `off`, `sec`, `ms`, `us`, and `ns` are also accepted case-insensitively. |

## Build

Build settings affect generated server projects and `vsr build` output without changing the API contract.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| build.target_cpu_native | Bool | false | No | true, false | When true, emitted projects include `.cargo/config.toml` with `target-cpu=native`. Use only when building and running on the same machine class. |
| build.release.lto | Bool or Enum | None | No | true, false, Thin, Fat | `true` maps to thin LTO. `false` disables emitted release-profile LTO overrides. |
| build.release.codegen_units | u32 | None | No | Positive integer | Emits `codegen-units` in `[profile.release]`. Values must be greater than zero. |
| build.release.strip_debug_symbols | Bool | false | No | true, false | Emits `strip = "debuginfo"` in `[profile.release]` for generated server projects. |
| build.artifacts.binary.path | String | Service-relative `&lt;input-stem&gt;` | No | Relative or absolute path | Controls the default binary output path for `vsr build`. Relative paths resolve from the `.eon` file directory. |
| build.artifacts.binary.env | String | None | No | Environment variable name | Optional env var override for the binary output path. `vsr` reads it only when this field is declared. |
| build.artifacts.bundle.path | String | Adjacent `&lt;binary&gt;.bundle` | No | Relative or absolute directory path | Controls the exported runtime bundle directory when the binary output is not overridden explicitly on the CLI. |
| build.artifacts.bundle.env | String | None | No | Environment variable name | Optional env var override for the bundle directory. `vsr` reads it only when this field is declared. |
| build.artifacts.cache.root | String | Service-relative `.vsr-build` | No | Relative or absolute directory path | Base directory for reusable generated-project caches. `vsr build` appends the package name and stable service hash under this root. |
| build.artifacts.cache.env | String | None | No | Environment variable name | Optional env var override for the build cache root. `vsr` reads it only when this field is declared. |
| build.artifacts.cache.cleanup | Enum | Reuse | No | Reuse, CleanBeforeBuild, RemoveOnSuccess | Controls reusable build-cache lifecycle for `vsr build`. `CleanBeforeBuild` clears the resolved cache root first; `RemoveOnSuccess` deletes it after a successful build unless `--keep-build-dir` is used. |

## Clients

Client generation settings control `vsr client ts` defaults and optional build-time automation without changing the API contract.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| clients.ts.output_dir.path | String | Service-relative `&lt;input-stem&gt;.client` | No | Relative or absolute directory path | Controls the default output directory for `vsr client ts`. Relative paths resolve from the `.eon` file directory. |
| clients.ts.output_dir.env | String | None | No | Environment variable name | Optional env var override for the TypeScript client output directory. `vsr` reads it only when this field is declared. |
| clients.ts.package_name.value | String | &lt;input-stem&gt;-client | No | npm package name string | Default package name written to the generated `package.json` for `vsr client ts`. |
| clients.ts.package_name.env | String | None | No | Environment variable name | Optional env var override for the generated client package name. `vsr` reads it only when this field is declared. |
| clients.ts.server_url | String | /api | No | Relative API base path | Default server URL embedded in the generated TypeScript client when `--server-url` is not passed. |
| clients.ts.emit_js | Bool | false | No | true, false | When true, emits dependency-free browser-ready `.js` modules alongside the generated TypeScript sources. |
| clients.ts.include_builtin_auth | Bool | true | No | true, false | Controls whether built-in auth routes are included in the generated TypeScript client when the CLI does not explicitly pass `--without-auth`. |
| clients.ts.exclude_tables | Array&lt;String&gt; | [] | No | Resource table names | Default resource tables excluded from generated TypeScript client operations. CLI `--exclude-table` values are added on top of this list. |
| clients.ts.automation.on_build | Bool | false | No | true, false | When true, `vsr build` and `vsr server build` automatically regenerate the TypeScript client after a successful server build. |
| clients.ts.automation.self_test | Bool | false | No | true, false | When `automation.on_build` is enabled, runs the generated client static self-test after regeneration and writes a JSON report. |
| clients.ts.automation.self_test_report.path | String | &lt;client-dir&gt;/self-test-report.json | No | Relative or absolute file path | Overrides the automated client self-test report location. Relative paths resolve from the `.eon` file directory. |
| clients.ts.automation.self_test_report.env | String | None | No | Environment variable name | Optional env var override for the automated client self-test report path. `vsr` reads it only when this field is declared. |

## Runtime

Runtime settings affect server behavior without changing the data model.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| runtime.compression.enabled | Bool | false | No | true, false | Enables dynamic HTTP response compression middleware in emitted servers. |
| runtime.compression.static_precompressed | Bool | false | No | true, false | Enables `.br` / `.gz` companion lookup for generated static mounts and causes `vsr build` to generate those companion files into `&lt;binary&gt;.bundle/`. |

## TLS

Any configured TLS field enables HTTPS/Rustls support in emitted servers.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| tls.cert_path | String | certs/dev-cert.pem | Required when TLS is enabled unless `tls.cert_path_env` resolves | Relative or absolute PEM path | Relative paths are resolved against the service or bundle base directory. |
| tls.key_path | String | certs/dev-key.pem | Required when TLS is enabled unless `tls.key_path_env` resolves | Relative or absolute PEM path | Relative paths are resolved against the service or bundle base directory. |
| tls.cert_path_env | String | TLS_CERT_PATH | No | Environment variable name | Overrides `tls.cert_path` at runtime when the env var is present. |
| tls.key_path_env | String | TLS_KEY_PATH | No | Environment variable name | Overrides `tls.key_path` at runtime when the env var is present. |

## Security Overview

Every key inside `security` is optional. Unset blocks keep the default open behavior.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.requests | Map | No custom extractor or query limits | No | See Request Security | Controls JSON body size limits and the maximum number of values accepted by `filter_&lt;field&gt;__in`. |
| security.cors | Map | No custom CORS policy | No | See CORS | Empty methods/headers lists fall back to runtime defaults. |
| security.trusted_proxies | Map | No trusted proxies | No | See Trusted Proxies | Used when extracting the client IP from forwarded headers. |
| security.rate_limits | Map | No auth rate limits | No | See Rate Limits | Currently applies to built-in auth login and register flows. |
| security.access | Map | Legacy inferred read access | No | See Access Defaults | Controls the service-wide default for resource read access when `resources[].access.read` is omitted. |
| security.headers | Map | No additional security headers | No | See Security Headers | Controls X-Frame-Options, nosniff, Referrer-Policy, and HSTS. |
| security.auth | Map | Built-in auth defaults | No | See Auth Settings | Controls JWT claims, TTLs, email flows, session cookies, and custom UI pages. |

## Access Defaults

Use this when you want authenticated reads by default and explicit opt-in for public resources.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.access.default_read | String | `inferred` | No | `inferred` or `authenticated` | When set to `authenticated`, resources must explicitly opt into anonymous reads with `resources[].access.read = public`. |

## Request Security

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.requests.json_max_bytes | usize | None | No | Positive integer | Sets the generated JSON extractor limit. Must be greater than 0 when provided. |
| security.requests.max_filter_in_values | usize | 100 | No | Positive integer | Caps the number of comma-separated values accepted by each `filter_&lt;field&gt;__in` query parameter. Must be greater than 0 when provided. |

## CORS

Runtime behavior when lists are empty: methods default to `GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD`; allowed headers default to `authorization, content-type, accept`.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.cors.origins | List&lt;String&gt; | [] | No | Absolute origins or `*` | Origins are validated as URIs. `*` cannot be combined with `allow_credentials = true`. |
| security.cors.origins_env | String | None | No | Environment variable name | The runtime splits the env value on commas and appends it to `origins`. |
| security.cors.allow_credentials | Bool | false | No | true, false | Cannot be combined with wildcard `*` origins. |
| security.cors.allow_methods | List&lt;String&gt; | [] | No | HTTP methods or `*` | Methods are validated using Actix/Web HTTP method parsing. |
| security.cors.allow_headers | List&lt;String&gt; | [] | No | Header names or `*` | Header names are validated using HTTP header parsing. |
| security.cors.expose_headers | List&lt;String&gt; | [] | No | Header names or `*` | Header names are validated using HTTP header parsing. |
| security.cors.max_age_seconds | usize | None | No | Positive integer | Must be greater than 0 when provided. |

## Trusted Proxies

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.trusted_proxies.proxies | List&lt;String&gt; | [] | No | IP addresses | Every entry must parse as an IP address. |
| security.trusted_proxies.proxies_env | String | None | No | Environment variable name | The runtime splits the env value on commas and appends valid IPs to `proxies`. |

## Rate Limits

Rate-limit rules are currently applied only to built-in auth endpoints.

Native CLI and newly emitted servers share one in-process budget across workers,
not across processes. The default store caps resident keys at 10,000 and accepted
timestamps at 100,000; per-key request limits above that timestamp capacity cannot
be served. Exhausted client quotas return 429 with rounded-up Retry-After.
Store/capacity failures return 503 without evicting live counters. Absent rules
disable enforcement; zero values are invalid. Store capacity is currently
configurable only by explicit Rust consumers, not through EON.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.rate_limits.create.&lt;resource&gt; | RateLimitRule | Unlimited | No | Map with positive `requests` and `window_seconds` | Use the resource's collection name. Each attempted create uses the signed-in account's quota. Anonymous requests use the client address. |
| security.rate_limits.login.requests | u32 | None | Required when `security.rate_limits.login` is set | Positive integer | Maximum requests allowed per window. |
| security.rate_limits.login.window_seconds | u64 | None | Required when `security.rate_limits.login` is set | Positive integer | Sliding window length in seconds. |
| security.rate_limits.register.requests | u32 | None | Required when `security.rate_limits.register` is set | Positive integer | Maximum requests allowed per window. |
| security.rate_limits.register.window_seconds | u64 | None | Required when `security.rate_limits.register` is set | Positive integer | Sliding window length in seconds. |

## Security Headers

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.headers.frame_options | Enum | None | No | Deny, SameOrigin | Accepted aliases include `same-origin` and `same_origin`. |
| security.headers.content_type_options | Bool | false | No | true, false | When true, adds `X-Content-Type-Options: nosniff`. |
| security.headers.referrer_policy | Enum | None | No | NoReferrer, SameOrigin, StrictOriginWhenCrossOrigin, NoReferrerWhenDowngrade, Origin, OriginWhenCrossOrigin, UnsafeUrl | Snake_case and hyphenated aliases are also accepted. |
| security.headers.hsts.max_age_seconds | u64 | None | Required when `security.headers.hsts` is set | Positive integer | Must be greater than 0. |
| security.headers.hsts.include_subdomains | Bool | false | No | true, false | Appends `includeSubDomains` to the HSTS header. |
| security.headers.content_security_policy | String | None | No | Single-line HTTP header value (for example `default-src 'self'`) | Adds a `Content-Security-Policy` response header. Empty values and invalid HTTP header values are rejected statically. |
| security.headers.permissions_policy | String | None | No | Single-line HTTP header value (for example `geolocation=(), camera=()`) | Adds a `Permissions-Policy` response header. Empty values and invalid HTTP header values are rejected statically. |

## Auth Settings

These settings configure the built-in auth/account routes. They do not affect custom resources unless you explicitly use auth-derived claims in row policies.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.auth.issuer | String | None | No | JWT issuer string | Included in generated JWTs and enforced during token validation when set. |
| security.auth.audience | String | None | No | JWT audience string | Included in generated JWTs and enforced during token validation when set. |
| security.auth.access_token_ttl_seconds | i64 | 86400 | No | Positive integer | Access-token lifetime in seconds. |
| security.auth.require_email_verification | Bool | false | No | true, false | When true, registration/login flows require email verification and `security.auth.email` must also be configured. |
| security.auth.verification_token_ttl_seconds | i64 | 86400 | No | Positive integer | Verification-token lifetime in seconds. |
| security.auth.password_reset_token_ttl_seconds | i64 | 3600 | No | Positive integer | Password-reset token lifetime in seconds. |
| security.auth.jwt | Map | None | No | See Auth JWT | Structured JWT signing/verification config with algorithm selection, key ids, and rotation support. |
| security.auth.jwt_secret | SecretRef | { env_or_file: "JWT_SECRET" } | No | See Secret References | Controls how built-in auth resolves the legacy shared-secret signing key. Prefer `security.auth.jwt` for new configs that need explicit algorithms or rotation. |
| security.auth.claims | Map&lt;ClaimName, ClaimMapping&gt; | None | No | Keyed map of claim names to claim mappings | Makes built-in auth claims explicit. Claim names must be unique and cannot use reserved fields such as `sub`, `roles`, `iss`, `aud`, `exp`, or `id`. |
| security.auth.session_cookie | Map | None | No | See Session Cookie | Enables cookie-based session auth in addition to bearer tokens. |
| security.auth.email | Map | None | No | See Auth Email | Configures transactional email for verification and password reset flows. |
| security.auth.portal | Map | None | No | See Auth UI Pages | Configures a custom account portal page path and title. |
| security.auth.admin_dashboard | Map | None | No | See Auth UI Pages | Configures a custom admin dashboard page path and title. |

```eon
security: {
    auth: {
        claims: {
            tenant_id: I64
            workspace_id: "claim_workspace_id"
            staff: { column: "is_staff", type: Bool }
            plan: String
        }
    }
}
```

## Auth JWT

Use `security.auth.jwt` for asymmetric keys or explicit rotation. Keep `security.auth.jwt_secret` only for the legacy shared-secret path.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.auth.jwt.algorithm | Enum | EdDSA when the `jwt` block exists and `algorithm` is omitted | No | HS256, HS384, HS512, ES256, ES384, EdDSA | Selects the signing and verification algorithm for built-in auth tokens. |
| security.auth.jwt.active_kid | String | None | Required when `verification_keys` are configured | Non-empty string | Emitted in the JWT header as `kid` for newly-issued tokens. |
| security.auth.jwt.signing_key | SecretRef | None | Yes | See Secret References | Signing key for JWT issuance. Asymmetric algorithms expect a private PEM. |
| security.auth.jwt.verification_keys[].kid | String | None | Required for each verification key | Non-empty string | Key id matched against the incoming JWT header `kid`. |
| security.auth.jwt.verification_keys[].key | SecretRef | None | Required for each verification key | See Secret References | Verification key material. Asymmetric algorithms expect a public PEM. |

```eon
security: {
    auth: {
        jwt: {
            algorithm: EdDSA
            active_kid: "2026-04"
            signing_key: { env_or_file: "JWT_SIGNING_KEY" }
            verification_keys: [
                { kid: "2026-04", key: { env_or_file: "JWT_VERIFYING_KEY" } }
                { kid: "2026-03", key: { env_or_file: "JWT_VERIFYING_KEY_PREVIOUS" } }
            ]
        }
    }
}
```

## Auth Claims

Explicit auth claim mappings let built-in auth expose predictable claim names without relying entirely on implicit `_id` / `claim_<name>` discovery. The keyed map name is the emitted JWT claim name. For `.eon` services, `vsr setup` also extends the built-in `user` table with those mapped columns automatically before admin creation. Use this for stable user/session attributes; use the `authorization` contract and runtime authz tables for permissions or scoped grants.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.auth.claims.&lt;claim_name&gt; | I64 \| String \| Bool \| String column name \| Map | If shorthand type is used, the column defaults to `&lt;claim_name&gt;` and the type defaults to the shorthand | No | `tenant_id: I64`, `workspace_id: "claim_workspace_id"`, or a full object | String shorthand means `column = &lt;string&gt;` with the default type `I64`. Use the object form when you need a non-`I64` type on a different column. |
| security.auth.claims.&lt;claim_name&gt;.column | String | The claim key name | No | SQL identifier in the built-in `user` table | When omitted in the object form, the claim key is also used as the column name. |
| security.auth.claims.&lt;claim_name&gt;.type | Enum | I64 | No | I64, String, Bool | Controls how built-in auth decodes the `user` column and exposes it in JWTs and `/api/auth/me`. |

Current runtime boundary:

- Row policies can consume explicit `I64`, `String`, and `Bool` claims when the target field uses the matching type.
- When `security.auth.claims` is configured, non-legacy `claim.<name>` references in row policies must be declared there.
- Legacy undeclared `claim.<name>` usage still only works for numeric `*_id` claims.

## Session Cookie

Cookie-session auth is opt-in. Once the block exists, defaults are filled for any omitted keys.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.auth.session_cookie.cookie_only | Bool | false | No | true or false | With this enabled the session cookie carries the access token and the login JSON contains only the CSRF token. |
| security.auth.session_cookie.name | String | vsr_session | No | Cookie name | Cannot be empty. `__Host-` prefixed names require `secure = true` and `path = "/"`. |
| security.auth.session_cookie.csrf_cookie_name | String | vsr_csrf | No | Cookie name | Must differ from `name`. `__Host-` prefix has the same constraints as the main cookie. |
| security.auth.session_cookie.csrf_header_name | String | x-csrf-token | No | HTTP header name | Used for CSRF validation on non-safe HTTP methods. |
| security.auth.session_cookie.path | String | / | No | Cookie path beginning with `/` | Must start with `/`. |
| security.auth.session_cookie.secure | Bool | true | No | true, false | Must be true when `same_site = None`. |
| security.auth.session_cookie.same_site | Enum | Strict | No | Strict, Lax, None | Parsed case-insensitively using lowercase/string aliases. |

## Auth Email

This block is required when email verification is mandatory.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.auth.email.from_email | String | None | Yes when the block is present | Email-like string | Must contain `@`. |
| security.auth.email.from_name | String | None | No | Display name | Optional sender display name. |
| security.auth.email.reply_to | String | None | No | Email-like string | Cannot be empty when provided. |
| security.auth.email.public_base_url | String | None | Required to send auth email | HTTPS URL, or HTTP loopback for development | Trusted base for auth email links; no request Host fallback. Missing/invalid values fail at email issuance. |
| security.auth.email.provider | Map | None | Yes when the block is present | See Auth Email Provider | Selects the outbound email provider implementation. |

## Auth Email Provider

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.auth.email.provider.kind | Enum | None | Yes | Resend, Smtp | Parsed case-insensitively. |
| security.auth.email.provider.api_key | SecretRef | None | Required for `kind = Resend` | See Secret References | Preferred Resend API key binding for new configs. |
| security.auth.email.provider.api_key_env | String (legacy) | None | No | Environment variable name | Backward-compatible shorthand for `security.auth.email.provider.api_key: { env_or_file: "..." }`. |
| security.auth.email.provider.api_base_url | String | None | No | Absolute URL | Optional override for the Resend API base URL. |
| security.auth.email.provider.connection_url | SecretRef | None | Required for `kind = Smtp` | See Secret References | Preferred SMTP connection binding for new configs. |
| security.auth.email.provider.connection_url_env | String (legacy) | None | No | Environment variable name | Backward-compatible shorthand for `security.auth.email.provider.connection_url: { env_or_file: "..." }`. |

## Auth UI Pages

Custom auth UI pages must not collide with built-in auth routes and each path must be unique.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| security.auth.portal.path | String | None | Yes when the block is present | Absolute path beginning with `/` | Cannot be empty or conflict with built-in auth paths such as `/auth/login`. |
| security.auth.portal.title | String | Account Portal | No | Display title | Defaults to `Account Portal` when omitted. |
| security.auth.admin_dashboard.path | String | None | Yes when the block is present | Absolute path beginning with `/` | Cannot be empty or conflict with built-in auth paths such as `/auth/login`. |
| security.auth.admin_dashboard.title | String | Admin Dashboard | No | Display title | Defaults to `Admin Dashboard` when omitted. |

## Field Types

These are the canonical built-in field type keywords accepted by `.eon`. Raw Rust type strings are also allowed.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| String | Rust field type | n/a | n/a | String | Stored as `TEXT`. Supports equality filters, `contains`, and sort. |
| I32 | Rust field type | n/a | n/a | i32 | Stored as `INTEGER`. Supports equality filters and sort. |
| I64 | Rust field type | n/a | n/a | i64 | Stored as `INTEGER`. Supports equality filters and sort. |
| F32 | Rust field type | n/a | n/a | f32 | Stored as `REAL`. Supports equality filters and sort. |
| F64 | Rust field type | n/a | n/a | f64 | Stored as `REAL`. Supports equality filters and sort. |
| Bool | Rust field type | n/a | n/a | bool | Stored as `INTEGER` on SQLite/MySQL and `BOOLEAN` on Postgres. Supports equality filters and sort. |
| DateTime | Rust field type | n/a | n/a | chrono::DateTime&lt;Utc&gt; | Stored as text-compatible values. Supports equality filters, range filters, and sort. |
| Date | Rust field type | n/a | n/a | chrono::NaiveDate | Stored as text-compatible values. Supports equality filters, range filters, and sort. |
| Time | Rust field type | n/a | n/a | chrono::NaiveTime | Stored as text-compatible values. Supports equality filters, range filters, and sort. |
| Uuid | Rust field type | n/a | n/a | uuid::Uuid | Stored as text/char values depending on backend. Supports equality filters and sort. |
| Decimal | Rust field type | n/a | n/a | rust_decimal::Decimal | Stored as text/varchar values. Supports equality filters but not generated sort helpers. |
| &lt;DeclaredEnumName&gt; | Named enum field type | n/a | n/a | Any name declared under `enums` | Stored as text and validated against the declared string values. Supports exact filters and the normal string sort helpers, but not contains filters. |
| Json | Rust field type | n/a | n/a | serde_json::Value | Stored as JSON text. Round-trips through the API as native JSON, but current generated/native list helpers do not expose equality, range, or contains filters for it. |
| JsonObject | Rust field type | n/a | n/a | serde_json::Value | Stored as JSON text and validated to be a JSON object. OpenAPI emits it as an object schema. Current list helpers do not expose equality, range, or contains filters for it. |
| JsonArray | Rust field type | n/a | n/a | serde_json::Value | Stored as JSON text and validated to be a JSON array. OpenAPI emits it as an array schema. Current list helpers do not expose equality, range, or contains filters for it. |
| List | Built-in collection field type | n/a | n/a | Use with `items`, for example `{ type: List, items: I64 }` | Stored as a JSON array encoded in text. OpenAPI emits an array schema based on `items`. Current generated/native list helpers do not expose equality, range, or contains filters for `List` fields. |
| Object | Built-in structured field type | n/a | n/a | Use with `fields`, for example `{ type: Object, fields: [{ name: "raw", type: String }] }` | Stored as a JSON object encoded in text. Nested fields are validated recursively in generated handlers and native `vsr serve`, and OpenAPI emits a closed object schema with nested properties. |
| "&lt;raw Rust type&gt;" | Rust field type | n/a | n/a | Any type parsable by `syn` | SQL type inference is best-effort. Structured-scalar-specific validation and filter helpers only apply to the built-in scalar keywords above. |

## Derived Behavior

These behaviors are not separate config keys, but they are part of the current `.eon` contract.

| Path | Type / Shape | Default | Required | Accepted Values | Notes |
| --- | --- | --- | --- | --- | --- |
| Resource naming | Derived rule | n/a | n/a | n/a | Resource names sanitize to Rust struct identifiers; table names default to the snake_case resource name. |
| ID handling | Derived rule | n/a | n/a | n/a | The field matching `id_field` is treated as the resource ID even if `id: true` is omitted. |
| Generated fields | Derived rule | n/a | n/a | n/a | Generated fields (`AutoIncrement`, `CreatedAt`, `UpdatedAt`) become optional in generated Rust types and are skipped from normal write payloads. |
| Field map shorthand | Derived rule | n/a | n/a | n/a | A field map entry like `title: String` is equivalent to `{ name: "title", type: String, nullable: false, id: false, generated: None }`. |
| Static SPA defaults | Derived rule | n/a | n/a | n/a | SPA mounts default both `index_file` and `fallback_file` to `index.html`. |
| SQLite runtime defaults | Derived rule | n/a | n/a | n/a | When `db: Sqlite` and `database.engine` is omitted, the runtime defaults to `TursoLocal(var/data/&lt;module&gt;.db)` with encrypted-local support via `TURSO_ENCRYPTION_KEY`. |
| Static precompression | Derived rule | n/a | n/a | n/a | When `runtime.compression.static_precompressed = true`, generated static mounts serve `.br`/`.gz` companion assets and `vsr build` generates those companions into the sidecar bundle. |

## Examples

### Minimal service

```eon
module: "blog_api"
resources: [
    {
        name: "Post"
        fields: [
            { name: "id", type: I64 }
            { name: "title", type: String }
            { name: "published", type: Bool }
        ]
    }
]
```

### Map-based resource and field syntax

```eon
resources: {
    Post: {
        list: { default_limit: 20, max_limit: 100 }
        fields: {
            id: { type: I64, id: true }
            title: { type: String, garde: { length: { min: 3, max: 120, mode: Chars } } }
            created_at: { type: DateTime, generated: CreatedAt }
        }
    }
}
```

### Service-level runtime, static, and security config

```eon
runtime: {
    compression: {
        enabled: true
        static_precompressed: true
    }
}
static: {
    mounts: [
        {
            mount: "/"
            dir: "web/dist"
            mode: Spa
            cache: NoStore
        }
        {
            mount: "/assets"
            dir: "web/dist/assets"
            mode: Directory
            cache: Immutable
        }
    ]
}
security: {
    requests: { json_max_bytes: 1048576 }
    cors: {
        origins: ["https://app.example.com"]
        allow_credentials: true
    }
    auth: {
        issuer: "vsr"
        session_cookie: { same_site: Strict }
    }
}
```

