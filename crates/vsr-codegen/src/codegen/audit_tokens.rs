//! Audit helper token generation shared by CRUD and resource-action handlers.

use proc_macro2::{Literal, TokenStream};
use quote::{format_ident, quote};
use syn::Path;

use super::super::model::{
    LifecycleHookAction, LifecycleHookConditionValue, ResourceLifecycleHookSpec, ResourceSpec,
    is_optional_type,
};
use super::list_bind_type;

pub(super) fn audit_sink_resource<'a>(
    resource: &ResourceSpec,
    resources: &'a [ResourceSpec],
) -> Option<&'a ResourceSpec> {
    let audit = resource.audit.as_ref()?;
    resources.iter().find(|candidate| {
        candidate.struct_ident == audit.resource || candidate.table_name == audit.resource
    })
}

pub(super) fn create_audit_event_kind(resource: &ResourceSpec) -> Option<String> {
    resource
        .audit
        .as_ref()
        .filter(|audit| audit.audits_create())
        .map(|_| "create".to_owned())
}

pub(super) fn update_audit_event_kind(
    resource: &ResourceSpec,
    action_name: Option<&str>,
) -> Option<String> {
    let audit = resource.audit.as_ref()?;
    if let Some(action_name) = action_name
        && audit.audits_action(action_name)
    {
        return Some(format!("action:{action_name}"));
    }

    audit.audits_update().then(|| "update".to_owned())
}

pub(super) fn delete_audit_event_kind(
    resource: &ResourceSpec,
    action_name: Option<&str>,
) -> Option<String> {
    let audit = resource.audit.as_ref()?;
    if let Some(action_name) = action_name
        && audit.audits_action(action_name)
    {
        return Some(format!("action:{action_name}"));
    }

    audit.audits_delete().then(|| "delete".to_owned())
}

pub(super) fn audit_helper_method_tokens(
    resource: &ResourceSpec,
    resources: &[ResourceSpec],
    runtime_crate: &Path,
) -> TokenStream {
    let sink = audit_sink_resource(resource, resources);
    let has_create_hooks = !resource.on_create.is_empty();
    let has_delete_hooks = !resource.on_delete.is_empty();
    if sink.is_none() && !has_create_hooks && !has_delete_hooks {
        return quote!();
    }

    let table_name = Literal::string(&resource.table_name);
    let id_field = Literal::string(&resource.id_field);
    let list_bind_ty = list_bind_type(resource);

    let fetch_helper = quote! {
        async fn fetch_unfiltered_by_id_for_audit<E>(
            id: i64,
            executor: &E,
        ) -> Result<Option<Self>, String>
        where
            E: #runtime_crate::vsr_runtime::typed_read::TypedItemReadExecutor<Self> + ?Sized,
        {
            let sql = format!(
                "SELECT * FROM {} WHERE {} = {}",
                #table_name,
                #id_field,
                Self::list_placeholder(1),
            );
            Self::execute_item_query(executor, &sql, vec![#list_bind_ty::Integer(id)]).await
        }
    };

    let create_hooks_helper = if has_create_hooks {
        lifecycle_hook_fn_tokens("run_on_create_hooks", resource, &resource.on_create, runtime_crate)
    } else {
        quote!()
    };
    let delete_hooks_helper = if has_delete_hooks {
        lifecycle_hook_fn_tokens("run_on_delete_hooks", resource, &resource.on_delete, runtime_crate)
    } else {
        quote!()
    };

    let audit_methods = if let Some(sink) = sink {
        let sink_table = Literal::string(&sink.table_name);
        let resource_name = Literal::string(&resource.struct_ident.to_string());
        quote! {
            fn audit_actor_user_id(user: &#runtime_crate::core::auth::UserContext) -> Option<i64> {
                (user.id != 0).then_some(user.id)
            }

            async fn insert_audit_event<E>(
                executor: &E,
                user: &#runtime_crate::core::auth::UserContext,
                event_kind: &str,
                record_id: i64,
                before: Option<&Self>,
                after: Option<&Self>,
            ) -> Result<(), HttpResponse>
            where
                E: #runtime_crate::vsr_runtime::statement::StatementExecutor + ?Sized,
            {
                let before = before
                    .map(|item| Self::serialize_item_value(item, None))
                    .transpose()?;
                let after = after
                    .map(|item| Self::serialize_item_value(item, None))
                    .transpose()?;
                let plan = #runtime_crate::vsr_runtime::audit::write::plan_audit_insert(
                    #runtime_crate::vsr_runtime::audit::write::AuditInsert {
                        sink_table: #sink_table,
                        resource_name: #resource_name,
                        event_kind,
                        record_id,
                        actor_user_id: Self::audit_actor_user_id(user),
                        actor_roles: &user.roles,
                        before: before.as_ref(),
                        after: after.as_ref(),
                    },
                    Self::list_placeholder,
                )
                .map_err(|error| #runtime_crate::core::errors::internal_error(error.to_string()))?;
                let mut statement = #runtime_crate::vsr_runtime::statement::Statement::new(&plan.sql);
                for bind in plan.binds {
                    statement = statement.bind(bind);
                }
                statement
                    .execute(executor)
                    .await
                    .map_err(|error| {
                        #runtime_crate::core::errors::internal_error(error.to_string())
                    })?;
                Ok(())
            }
        }
    } else {
        quote!()
    };

    quote! {
        #fetch_helper
        #create_hooks_helper
        #delete_hooks_helper
        #audit_methods
    }
}

fn lifecycle_hook_fn_tokens(
    fn_name: &str,
    resource: &ResourceSpec,
    hooks: &[ResourceLifecycleHookSpec],
    runtime_crate: &Path,
) -> TokenStream {
    let fn_ident = format_ident!("{fn_name}");
    let hook_statements = hooks.iter().map(|hook| {
        let sql = Literal::string(&hook.counter_update_sql(resource.db));
        let delta = hook.by;
        let target_id_field = resource
            .find_field(&hook.target_id_field)
            .expect("validated lifecycle hook target_id_field should exist");
        let target_id_ident = &target_id_field.ident;
        let execute_update = match hook.action {
            LifecycleHookAction::Increment => quote! {
                #runtime_crate::vsr_runtime::statement::Statement::new(#sql)
                    .bind(#delta)
                    .bind(target_id)
                    .execute(executor)
                    .await
                    .map_err(|error| {
                        #runtime_crate::core::errors::internal_error(error.to_string())
                    })?;
            },
            LifecycleHookAction::Decrement => quote! {
                #runtime_crate::vsr_runtime::statement::Statement::new(#sql)
                    .bind(#delta)
                    .bind(#delta)
                    .bind(target_id)
                    .execute(executor)
                    .await
                    .map_err(|error| {
                        #runtime_crate::core::errors::internal_error(error.to_string())
                    })?;
            },
        };
        let target_update = if is_optional_type(&target_id_field.ty) {
            quote! {
                if let Some(target_id) = item.#target_id_ident.map(i64::from) {
                    #execute_update
                }
            }
        } else {
            quote! {
                {
                    let target_id = i64::from(item.#target_id_ident);
                    #execute_update
                }
            }
        };

        if hook.when.is_empty() {
            target_update
        } else {
            let checks = hook.when.iter().map(|condition| {
                let cond_field = resource
                    .find_field(&condition.field)
                    .expect("validated lifecycle hook condition field should exist");
                let cond_ident = &cond_field.ident;
                let optional = is_optional_type(&cond_field.ty);
                match (&condition.value, optional) {
                    (LifecycleHookConditionValue::String(value), true) => {
                        let value = Literal::string(value);
                        quote!(item.#cond_ident.as_deref() == Some(#value))
                    }
                    (LifecycleHookConditionValue::String(value), false) => {
                        let value = Literal::string(value);
                        quote!(item.#cond_ident.as_str() == #value)
                    }
                    (LifecycleHookConditionValue::Integer(value), true) => {
                        quote!(item.#cond_ident.map(i64::from) == Some(#value))
                    }
                    (LifecycleHookConditionValue::Integer(value), false) => {
                        quote!(i64::from(item.#cond_ident) == #value)
                    }
                    (LifecycleHookConditionValue::Bool(value), true) => {
                        quote!(item.#cond_ident == Some(#value))
                    }
                    (LifecycleHookConditionValue::Bool(value), false) => {
                        quote!(item.#cond_ident == #value)
                    }
                }
            });
            quote! {
                if #(#checks)&&* {
                    #target_update
                }
            }
        }
    });

    quote! {
        async fn #fn_ident<E>(executor: &E, item: &Self) -> Result<(), HttpResponse>
        where
            E: #runtime_crate::vsr_runtime::statement::StatementExecutor + ?Sized,
        {
            #(#hook_statements)*
            Ok(())
        }
    }
}
