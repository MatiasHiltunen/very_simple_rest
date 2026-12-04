//! Compatibility facade for Actix security middleware in `vsr-runtime`.

/// Charge every attempted create before executing its SQL authorization policy.
pub async fn admit_create(req: &actix_web::HttpRequest, resource: &str, user: Option<i64>) -> Option<actix_web::HttpResponse> {
    use actix_web::{web, HttpResponse};
    use std::time::Duration;
    use vsr_runtime::rate_limit::{MemoryRateLimitStore, RateLimitDecision, RateLimitKey, RateLimitStore};
    let security = req.app_data::<web::Data<SecurityConfig>>()?;
    let rule = security.rate_limits.create.get(resource)?;
    let Some(store) = req.app_data::<web::Data<MemoryRateLimitStore>>() else {
        return Some(HttpResponse::ServiceUnavailable().finish());
    };
    let principal = user.map_or_else(
        || format!("ip:{:?}", request_client_ip(req, security)),
        |id| format!("user:{id}"),
    );
    let key = RateLimitKey::PerUserRoute { user_id: principal, resource: resource.into(), action: "create".into() };
    match store.check_and_increment(&key, rule.requests, Duration::from_secs(rule.window_seconds)).await {
        Ok(RateLimitDecision::Allowed { .. }) => None,
        Ok(RateLimitDecision::Denied { retry_after_secs }) => Some(HttpResponse::TooManyRequests()
            .insert_header(("Retry-After", retry_after_secs.to_string()))
            .json(serde_json::json!({"code":"rate_limited","message":"Too many attempts. Try again later."}))),
        Err(_) => Some(HttpResponse::ServiceUnavailable().finish()),
    }
}

pub use vsr_runtime::security::actix::{
    RequireAnonClient, RequireAnonClientMiddleware, configure_scope_security, cors_middleware,
    request_client_ip, require_default_anon_client_middleware, resolved_default_anon_client_key,
    security_headers_middleware,
};

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{http::StatusCode, test, web};
    use vsr_runtime::rate_limit::MemoryRateLimitStore;

    #[actix_web::test]
    async fn create_budget_follows_the_account_across_addresses() {
        let mut settings = SecurityConfig::default();
        settings.rate_limits.create.insert("solves".into(), RateLimitRule { requests: 1, window_seconds: 60 });
        let settings = web::Data::new(settings);
        let store = web::Data::new(MemoryRateLimitStore::default());
        let request = |ip: &str| test::TestRequest::post().peer_addr(ip.parse().unwrap())
            .app_data(settings.clone()).app_data(store.clone()).to_http_request();
        let a = request("192.0.2.1:1024");
        let b = request("192.0.2.2:1024");
        assert!(admit_create(&a, "solves", Some(7)).await.is_none());
        assert_eq!(admit_create(&b, "solves", Some(7)).await.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(admit_create(&b, "solves", Some(8)).await.is_none());
        assert!(admit_create(&b, "teams", Some(7)).await.is_none());
    }
}
pub use vsr_runtime::security::{
    AccessSecurity, CorsSecurity, DEFAULT_ANON_CLIENT_FALLBACK_KEY,
    DEFAULT_ANON_CLIENT_HEADER_NAME, DEFAULT_ANON_CLIENT_KEY_ENV, DEFAULT_MAX_FILTER_IN_VALUES,
    DefaultReadAccess, FrameOptions, HeaderSecurity, Hsts, RateLimitRule, RateLimitSecurity,
    ReferrerPolicy, RequestSecurity, SecurityConfig, TrustedProxySecurity,
};
