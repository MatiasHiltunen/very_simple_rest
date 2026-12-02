//! Read augmentation token generators for `aggregate`, `exists`, and `embed` API projections.
//!
//! Shares batched SQL planning and execution with `vsr_runtime::read_augment` so
//! emitted/proc-macro services execute the exact same zero-N+1 queries and target
//! row-level read policies as native `vsr serve`.

use proc_macro2::{Literal, TokenStream};
use quote::quote;
use syn::Path;

use super::super::model::{
    DbBackend, ReadAggregateOp, ReadAugmentSortOrder, ReadAugmentValueSpec, ReadAugmentationKind,
    ReadAugmentationSpec, ResourceSpec, is_optional_type, read_requires_auth,
};
use super::{list_bind_type, policy_plan_ident};

/// Emit `pub(super)` helper methods on resources referenced as read-augmentation targets.
pub(super) fn read_augment_target_helper_tokens(
    resource: &ResourceSpec,
    resources: &[ResourceSpec],
    runtime_crate: &Path,
) -> TokenStream {
    let resource_name = resource.struct_ident.to_string();
    let is_target = resources.iter().any(|candidate| {
        candidate
            .read_augmentations
            .iter()
            .any(|aug| aug.target_resource == resource_name)
    });
    if !is_target {
        return quote!();
    }

    let is_embed_target = resources.iter().any(|candidate| {
        candidate.read_augmentations.iter().any(|aug| {
            aug.target_resource == resource_name
                && matches!(aug.kind, ReadAugmentationKind::Embed { .. })
        })
    });

    let target_read_requires_auth = read_requires_auth(resource);
    let policy_plan_body = if resource.policies.has_read_filters() {
        let plan_ident = policy_plan_ident(resource);
        let list_bind_ty = list_bind_type(resource);
        let admin_bypass_branch = if resource.policies.admin_bypass {
            quote! {
                if user.roles.iter().any(|candidate| candidate == "admin") {
                    return #runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy::allow_unfiltered();
                }
            }
        } else {
            quote!()
        };
        quote! {
            if #target_read_requires_auth && !is_authenticated {
                return #runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy::deny();
            }
            if !Self::can_read(user) {
                return #runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy::deny();
            }
            #admin_bypass_branch
            match Self::read_policy_plan(user, start_index) {
                #plan_ident::Resolved { condition, binds } => {
                    #runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy {
                        allowed: true,
                        sql: Some(condition),
                        binds: binds
                            .into_iter()
                            .map(#list_bind_ty::into_runtime_value)
                            .collect(),
                    }
                }
                #plan_ident::Indeterminate => {
                    #runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy::deny()
                }
            }
        }
    } else {
        quote! {
            let _ = start_index;
            if #target_read_requires_auth && !is_authenticated {
                return #runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy::deny();
            }
            if !Self::can_read(user) {
                return #runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy::deny();
            }
            #runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy::allow_unfiltered()
        }
    };

    let embed_query_helper = if is_embed_target {
        quote! {
            #[allow(dead_code)]
            pub(super) async fn execute_embed_query(
                db: &DbPool,
                db_backend: #runtime_crate::vsr_runtime::model::DbBackend,
                augmentation: &#runtime_crate::vsr_runtime::model::ReadAugmentationSpec,
                unique_parent_ids: &[i64],
                principal: &#runtime_crate::vsr_runtime::read_augment::AugmentPrincipal<'_>,
                policy: &#runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy,
            ) -> Result<Vec<Self>, String> {
                #runtime_crate::vsr_runtime::read_augment::execute_embed_typed::<Self, _>(
                    db,
                    db_backend,
                    augmentation,
                    unique_parent_ids,
                    principal,
                    policy,
                )
                .await
            }
        }
    } else {
        quote!()
    };

    quote! {
        #[allow(dead_code)]
        pub(super) fn read_augment_policy_plan(
            user: &#runtime_crate::core::auth::UserContext,
            is_authenticated: bool,
            start_index: usize,
        ) -> #runtime_crate::vsr_runtime::read_augment::PlannedAugmentPolicy {
            #policy_plan_body
        }

        #embed_query_helper
    }
}

/// Emit `apply_read_augmentations` and async response helpers on resources with augmentations.
pub(super) fn read_augment_apply_method_tokens(
    resource: &ResourceSpec,
    resources: &[ResourceSpec],
    list_response_ty: &TokenStream,
    list_response_struct_ident: &syn::Ident,
    runtime_crate: &Path,
) -> TokenStream {
    if resource.read_augmentations.is_empty() {
        return quote!();
    }

    let db_tokens = db_backend_tokens(resource.db, runtime_crate);
    let id_field_spec = resource
        .find_field(resource.id_field.as_str())
        .expect("validated resource id field should exist");
    let id_ident = &id_field_spec.ident;
    let extract_parent_id = if is_optional_type(&id_field_spec.ty) {
        quote!(item.#id_ident.map(i64::from))
    } else {
        quote!(Some(i64::from(item.#id_ident)))
    };

    let augmentation_blocks = resource.read_augmentations.iter().map(|aug| {
        let target_resource = resources
            .iter()
            .find(|candidate| candidate.struct_ident == aug.target_resource)
            .expect("validated read augmentation target resource should exist");
        let target_struct_ident = &target_resource.struct_ident;
        let api_name = Literal::string(&aug.api_name);
        let spec_tokens = read_augmentation_spec_tokens(aug, runtime_crate);

        let execute_block = match &aug.kind {
            ReadAugmentationKind::Aggregate {
                op: ReadAggregateOp::Count,
            } => quote! {
                let counts = #runtime_crate::vsr_runtime::read_augment::execute_aggregate_count(
                    db,
                    #db_tokens,
                    &spec,
                    &dedup_ids,
                    &principal,
                    &policy,
                )
                .await
                .map_err(#runtime_crate::core::errors::internal_error)?;
                for (value, parent_id) in values.iter_mut().zip(parent_ids.iter()) {
                    if let Some(object) = value.as_object_mut() {
                        let count = parent_id
                            .and_then(|id| counts.get(&id).copied())
                            .unwrap_or(0);
                        object.insert(
                            #api_name.to_owned(),
                            #runtime_crate::serde_json::Value::from(count),
                        );
                    }
                }
            },
            ReadAugmentationKind::Exists => quote! {
                let matched = #runtime_crate::vsr_runtime::read_augment::execute_exists(
                    db,
                    #db_tokens,
                    &spec,
                    &dedup_ids,
                    &principal,
                    &policy,
                )
                .await
                .map_err(#runtime_crate::core::errors::internal_error)?;
                for (value, parent_id) in values.iter_mut().zip(parent_ids.iter()) {
                    if let Some(object) = value.as_object_mut() {
                        let exists = parent_id.is_some_and(|id| matched.contains(&id));
                        object.insert(
                            #api_name.to_owned(),
                            #runtime_crate::serde_json::Value::Bool(exists),
                        );
                    }
                }
            },
            ReadAugmentationKind::Embed { limit, .. } => {
                let join_field_spec = target_resource
                    .find_field(&aug.join_field)
                    .expect("validated read augmentation join field should exist");
                let join_ident = &join_field_spec.ident;
                let extract_join_id = if is_optional_type(&join_field_spec.ty) {
                    quote! {
                        let Some(join_parent_id) = row.#join_ident.map(i64::from) else {
                            continue;
                        };
                    }
                } else {
                    quote! {
                        let join_parent_id = i64::from(row.#join_ident);
                    }
                };
                let limit_usize = *limit as usize;
                quote! {
                    let rows = super::#target_struct_ident::execute_embed_query(
                        db,
                        #db_tokens,
                        &spec,
                        &dedup_ids,
                        &principal,
                        &policy,
                    )
                    .await
                    .map_err(#runtime_crate::core::errors::internal_error)?;
                    let mut grouped: ::std::collections::HashMap<i64, Vec<#runtime_crate::serde_json::Value>> =
                        ::std::collections::HashMap::new();
                    for row in &rows {
                        #extract_join_id
                        let bucket = grouped.entry(join_parent_id).or_default();
                        if bucket.len() >= #limit_usize {
                            continue;
                        }
                        let encoded = super::#target_struct_ident::serialize_item_value(row, None)?;
                        bucket.push(encoded);
                    }
                    for (value, parent_id) in values.iter_mut().zip(parent_ids.iter()) {
                        if let Some(object) = value.as_object_mut() {
                            let embedded = parent_id
                                .and_then(|id| grouped.remove(&id))
                                .unwrap_or_default();
                            object.insert(
                                #api_name.to_owned(),
                                #runtime_crate::serde_json::Value::Array(embedded),
                            );
                        }
                    }
                }
            }
        };

        quote! {
            if context_fields.is_none_or(|fields| fields.iter().any(|field| *field == #api_name)) {
                let spec = #spec_tokens;
                let policy_start = #runtime_crate::vsr_runtime::read_augment::augment_policy_start_index(
                    &spec,
                    dedup_ids.len(),
                );
                let policy = super::#target_struct_ident::read_augment_policy_plan(
                    user,
                    is_authenticated,
                    policy_start,
                );
                #execute_block
            }
        }
    });

    quote! {
        async fn apply_read_augmentations(
            values: &mut [#runtime_crate::serde_json::Value],
            parent_ids: &[Option<i64>],
            context_fields: Option<&'static [&'static str]>,
            user: &#runtime_crate::core::auth::UserContext,
            is_authenticated: bool,
            db: &DbPool,
        ) -> Result<(), HttpResponse> {
            if values.is_empty() {
                return Ok(());
            }
            let raw_ids = parent_ids.iter().flatten().copied().collect::<Vec<_>>();
            let dedup_ids = #runtime_crate::vsr_runtime::read_augment::unique_parent_ids(&raw_ids);
            let principal = #runtime_crate::vsr_runtime::read_augment::AugmentPrincipal {
                user_id: is_authenticated.then_some(user.id),
                claims: &user.claims,
            };
            #(#augmentation_blocks)*
            if let Some(fields) = context_fields {
                for value in values.iter_mut() {
                    if let Some(object) = value.as_object_mut() {
                        object.retain(|key, _| fields.iter().any(|field| *field == key));
                    }
                }
            }
            Ok(())
        }

        async fn augmented_item_ok_response(
            item: &Self,
            requested: Option<&str>,
            user: &#runtime_crate::core::auth::UserContext,
            is_authenticated: bool,
            db: &DbPool,
        ) -> HttpResponse {
            let context_fields = match Self::response_context_fields(requested) {
                Ok(fields) => fields,
                Err(response) => return response,
            };
            let mut value = match Self::serialize_item_value(item, None) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let parent_id = #extract_parent_id;
            if let Err(response) = Self::apply_read_augmentations(
                ::std::slice::from_mut(&mut value),
                &[parent_id],
                context_fields,
                user,
                is_authenticated,
                db,
            )
            .await
            {
                return response;
            }
            HttpResponse::Ok().json(value)
        }

        async fn augmented_item_created_response(
            item: &Self,
            req: &HttpRequest,
            id: i64,
            requested: Option<&str>,
            user: &#runtime_crate::core::auth::UserContext,
            is_authenticated: bool,
            db: &DbPool,
        ) -> HttpResponse {
            let context_fields = match Self::response_context_fields(requested) {
                Ok(fields) => fields,
                Err(response) => return response,
            };
            let mut value = match Self::serialize_item_value(item, None) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let parent_id = #extract_parent_id;
            if let Err(response) = Self::apply_read_augmentations(
                ::std::slice::from_mut(&mut value),
                &[parent_id],
                context_fields,
                user,
                is_authenticated,
                db,
            )
            .await
            {
                return response;
            }
            HttpResponse::Created()
                .append_header(("Location", Self::created_location(req, id)))
                .json(value)
        }

        async fn augmented_list_ok_response(
            response: #list_response_ty,
            requested: Option<&str>,
            user: &#runtime_crate::core::auth::UserContext,
            is_authenticated: bool,
            db: &DbPool,
        ) -> HttpResponse {
            let context_fields = match Self::response_context_fields(requested) {
                Ok(fields) => fields,
                Err(response) => return response,
            };
            let #list_response_struct_ident {
                items,
                total,
                count,
                limit,
                offset,
                next_offset,
                next_cursor,
            } = response;
            let parent_ids = items
                .iter()
                .map(|item| #extract_parent_id)
                .collect::<Vec<_>>();
            let mut values = match items
                .iter()
                .map(|item| Self::serialize_item_value(item, None))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(values) => values,
                Err(response) => return response,
            };
            if let Err(response) = Self::apply_read_augmentations(
                values.as_mut_slice(),
                parent_ids.as_slice(),
                context_fields,
                user,
                is_authenticated,
                db,
            )
            .await
            {
                return response;
            }
            HttpResponse::Ok().json(#runtime_crate::serde_json::json!({
                "items": values,
                "total": total,
                "count": count,
                "limit": limit,
                "offset": offset,
                "next_offset": next_offset,
                "next_cursor": next_cursor,
            }))
        }
    }
}

fn db_backend_tokens(db: DbBackend, runtime_crate: &Path) -> TokenStream {
    match db {
        DbBackend::Sqlite => quote!(#runtime_crate::vsr_runtime::model::DbBackend::Sqlite),
        DbBackend::Postgres => quote!(#runtime_crate::vsr_runtime::model::DbBackend::Postgres),
        DbBackend::Mysql => quote!(#runtime_crate::vsr_runtime::model::DbBackend::Mysql),
    }
}

fn read_augmentation_spec_tokens(
    aug: &ReadAugmentationSpec,
    runtime_crate: &Path,
) -> TokenStream {
    let api_name = Literal::string(&aug.api_name);
    let target_resource = Literal::string(&aug.target_resource);
    let target_table = Literal::string(&aug.target_table);
    let target_id_column = Literal::string(&aug.target_id_column);
    let join_field = Literal::string(&aug.join_field);
    let conditions = aug.conditions.iter().map(|condition| {
        let field = Literal::string(&condition.field);
        let value = match &condition.value {
            ReadAugmentValueSpec::ParentId => {
                quote!(#runtime_crate::vsr_runtime::model::ReadAugmentValueSpec::ParentId)
            }
            ReadAugmentValueSpec::UserId => {
                quote!(#runtime_crate::vsr_runtime::model::ReadAugmentValueSpec::UserId)
            }
            ReadAugmentValueSpec::Claim(name) => {
                let name = Literal::string(name);
                quote!(#runtime_crate::vsr_runtime::model::ReadAugmentValueSpec::Claim(#name.to_owned()))
            }
            ReadAugmentValueSpec::String(value) => {
                let value = Literal::string(value);
                quote!(#runtime_crate::vsr_runtime::model::ReadAugmentValueSpec::String(#value.to_owned()))
            }
            ReadAugmentValueSpec::Integer(value) => {
                quote!(#runtime_crate::vsr_runtime::model::ReadAugmentValueSpec::Integer(#value))
            }
            ReadAugmentValueSpec::Bool(value) => {
                quote!(#runtime_crate::vsr_runtime::model::ReadAugmentValueSpec::Bool(#value))
            }
        };
        quote! {
            #runtime_crate::vsr_runtime::model::ReadAugmentConditionSpec {
                field: #field.to_owned(),
                value: #value,
            }
        }
    });
    let kind = match &aug.kind {
        ReadAugmentationKind::Aggregate {
            op: ReadAggregateOp::Count,
        } => quote! {
            #runtime_crate::vsr_runtime::model::ReadAugmentationKind::Aggregate {
                op: #runtime_crate::vsr_runtime::model::ReadAggregateOp::Count,
            }
        },
        ReadAugmentationKind::Exists => quote! {
            #runtime_crate::vsr_runtime::model::ReadAugmentationKind::Exists
        },
        ReadAugmentationKind::Embed {
            sort_by,
            sort_order,
            limit,
        } => {
            let sort_by = match sort_by {
                Some(col) => {
                    let col = Literal::string(col);
                    quote!(Some(#col.to_owned()))
                }
                None => quote!(None),
            };
            let sort_order = match sort_order {
                ReadAugmentSortOrder::Asc => {
                    quote!(#runtime_crate::vsr_runtime::model::ReadAugmentSortOrder::Asc)
                }
                ReadAugmentSortOrder::Desc => {
                    quote!(#runtime_crate::vsr_runtime::model::ReadAugmentSortOrder::Desc)
                }
            };
            quote! {
                #runtime_crate::vsr_runtime::model::ReadAugmentationKind::Embed {
                    sort_by: #sort_by,
                    sort_order: #sort_order,
                    limit: #limit,
                }
            }
        }
    };

    quote! {
        #runtime_crate::vsr_runtime::model::ReadAugmentationSpec {
            api_name: #api_name.to_owned(),
            target_resource: #target_resource.to_owned(),
            target_table: #target_table.to_owned(),
            target_id_column: #target_id_column.to_owned(),
            join_field: #join_field.to_owned(),
            conditions: vec![#(#conditions),*],
            kind: #kind,
        }
    }
}
