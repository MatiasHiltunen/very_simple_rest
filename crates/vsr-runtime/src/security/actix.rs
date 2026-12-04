//! Actix security middleware and request adapters.

use std::{env, net::IpAddr, rc::Rc, str::FromStr};

use actix_cors::Cors;
use actix_web::{
    Error, HttpRequest,
    body::{EitherBody, MessageBody},
    dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready},
    http::header::{HeaderName, HeaderValue},
    middleware::DefaultHeaders,
    web,
};
use dotenvy::dotenv;
use futures_util::future::{LocalBoxFuture, Ready, ready};

use super::{
    CorsSecurity, DEFAULT_ANON_CLIENT_FALLBACK_KEY, DEFAULT_ANON_CLIENT_HEADER_NAME,
    DEFAULT_ANON_CLIENT_KEY_ENV, SecurityConfig, TrustedProxySecurity,
};

/// Attach security and authentication settings to an Actix scope.
pub fn configure_scope_security(cfg: &mut web::ServiceConfig, security: &SecurityConfig) {
    crate::http::actix_errors::configure_extractor_errors_with_limit(
        cfg,
        security.requests.json_max_bytes,
    );
    cfg.app_data(web::Data::new(security.clone()));
    cfg.app_data(web::Data::new(security.auth.clone()));
}
use crate::config_secret::{SecretRef, load_optional_secret};

/// Reject requests without the configured anonymous client key.
#[derive(Clone, Debug)]
pub struct RequireAnonClient {
    header_name: HeaderName,
    expected_key: String,
}

impl RequireAnonClient {
    /// Construct middleware with a header name and expected key.
    pub fn new(header_name: HeaderName, expected_key: impl Into<String>) -> Self {
        Self {
            header_name,
            expected_key: expected_key.into(),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for RequireAnonClient
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = RequireAnonClientMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RequireAnonClientMiddleware {
            service: Rc::new(service),
            header_name: self.header_name.clone(),
            expected_key: self.expected_key.clone(),
        }))
    }
}

/// Per-service anonymous client key validator.
pub struct RequireAnonClientMiddleware<S> {
    service: Rc<S>,
    header_name: HeaderName,
    expected_key: String,
}

impl<S, B> Service<ServiceRequest> for RequireAnonClientMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let header_name = self.header_name.clone();
        let expected_key = self.expected_key.clone();
        let service = Rc::clone(&self.service);

        Box::pin(async move {
            if !request_has_valid_anon_client_key(
                req.request(),
                &header_name,
                expected_key.as_str(),
            ) {
                let response = actix_web::HttpResponse::Unauthorized().json(serde_json::json!({
                    "code": "invalid_anon_client",
                    "message": "Missing or invalid anonymous client key"
                }));
                return Ok(req.into_response(response).map_into_right_body());
            }

            service
                .call(req)
                .await
                .map(ServiceResponse::map_into_left_body)
        })
    }
}

/// Build anonymous client middleware from the default environment setting.
pub fn require_default_anon_client_middleware() -> Result<RequireAnonClient, String> {
    let header_name = HeaderName::from_static(DEFAULT_ANON_CLIENT_HEADER_NAME);
    let expected_key = resolved_default_anon_client_key()?;
    Ok(RequireAnonClient::new(header_name, expected_key))
}

/// Resolve the anonymous client key, falling back to the built-in value.
pub fn resolved_default_anon_client_key() -> Result<String, String> {
    let _ = dotenv();
    match load_optional_secret(
        &SecretRef::env_or_file(DEFAULT_ANON_CLIENT_KEY_ENV),
        "anonymous client key",
    ) {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Ok(DEFAULT_ANON_CLIENT_FALLBACK_KEY.to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

/// Build Actix security response headers from shared settings.
pub fn security_headers_middleware(security: &SecurityConfig) -> DefaultHeaders {
    let mut headers = DefaultHeaders::new();

    // The same API URL can return a different projection to a signed-in organizer.
    // Static mounts supply their own explicit cache policy.
    if security.auth.session_cookie.is_some() {
        headers = headers.add(("cache-control", "private, no-store"));
    }

    if let Some(frame_options) = security.headers.frame_options {
        headers = headers.add((
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static(frame_options.as_header_value()),
        ));
    }

    if security.headers.content_type_options {
        headers = headers.add((
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ));
    }

    if let Some(referrer_policy) = security.headers.referrer_policy {
        headers = headers.add((
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static(referrer_policy.as_header_value()),
        ));
    }

    if let Some(hsts) = &security.headers.hsts {
        let mut value = format!("max-age={}", hsts.max_age_seconds);
        if hsts.include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers = headers.add((HeaderName::from_static("strict-transport-security"), value));
        }
    }

    if let Some(csp) = security.headers.content_security_policy.as_deref()
        && let Ok(value) = HeaderValue::from_str(csp)
    {
        headers = headers.add((HeaderName::from_static("content-security-policy"), value));
    }

    if let Some(permissions_policy) = security.headers.permissions_policy.as_deref()
        && let Ok(value) = HeaderValue::from_str(permissions_policy)
    {
        headers = headers.add((HeaderName::from_static("permissions-policy"), value));
    }

    headers
}

/// Build Actix CORS middleware from shared settings.
pub fn cors_middleware(security: &SecurityConfig) -> Cors {
    let mut cors = Cors::default();
    let origins = resolved_cors_origins(&security.cors);
    let allow_any_origin = origins.iter().any(|origin| origin == "*");

    if allow_any_origin && security.cors.allow_credentials {
        log::error!(
            "Ignoring wildcard CORS origin because `allow_credentials` is enabled; set explicit origins instead"
        );
    } else if allow_any_origin {
        cors = cors.allow_any_origin();
    }

    for origin in origins
        .iter()
        .filter(|origin| origin.as_str() != "*")
        .map(String::as_str)
    {
        cors = cors.allowed_origin(origin);
    }

    let methods = if security.cors.allow_methods.is_empty() {
        vec!["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
    } else {
        security
            .cors
            .allow_methods
            .iter()
            .map(String::as_str)
            .collect()
    };
    cors = if methods.contains(&"*") {
        cors.allow_any_method()
    } else {
        cors.allowed_methods(methods)
    };

    let headers = if security.cors.allow_headers.is_empty() {
        vec![
            "authorization",
            "content-type",
            "accept",
            DEFAULT_ANON_CLIENT_HEADER_NAME,
        ]
    } else {
        let mut headers = security
            .cors
            .allow_headers
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        if !headers
            .iter()
            .any(|header| header.eq_ignore_ascii_case(DEFAULT_ANON_CLIENT_HEADER_NAME))
        {
            headers.push(DEFAULT_ANON_CLIENT_HEADER_NAME);
        }
        headers
    };
    cors = if headers.contains(&"*") {
        cors.allow_any_header()
    } else {
        cors.allowed_headers(headers)
    };

    if !security.cors.expose_headers.is_empty() {
        let expose_headers = security
            .cors
            .expose_headers
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        cors = if expose_headers.contains(&"*") {
            cors.expose_any_header()
        } else {
            cors.expose_headers(expose_headers)
        };
    }

    if security.cors.allow_credentials {
        cors = cors.supports_credentials();
    }

    if let Some(max_age_seconds) = security.cors.max_age_seconds {
        cors = cors.max_age(max_age_seconds);
    }

    cors
}

fn request_has_valid_anon_client_key(
    req: &HttpRequest,
    header_name: &HeaderName,
    expected_key: &str,
) -> bool {
    req.headers()
        .get(header_name)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == expected_key)
}

/// Resolve the caller IP using configured trusted proxies.
pub fn request_client_ip(req: &HttpRequest, security: &SecurityConfig) -> Option<IpAddr> {
    let peer = req.peer_addr()?;
    let trusted_proxies = resolved_trusted_proxies(&security.trusted_proxies);
    let mut headers = crate::http::HeaderFields::default();
    for (name, value) in req.headers() {
        if headers.append(name.as_str(), value.as_bytes()).is_err() {
            return Some(peer.ip());
        }
    }
    super::resolve_client_ip(Some(peer), &headers, &trusted_proxies)
}

fn resolved_cors_origins(cors: &CorsSecurity) -> Vec<String> {
    let mut origins = cors.origins.clone();

    if let Some(env_var) = &cors.origins_env
        && let Ok(value) = env::var(env_var)
    {
        origins.extend(
            value
                .split(',')
                .map(str::trim)
                .filter(|origin| !origin.is_empty())
                .map(ToOwned::to_owned),
        );
    }

    origins.sort();
    origins.dedup();
    origins
}

fn resolved_trusted_proxies(config: &TrustedProxySecurity) -> Vec<IpAddr> {
    let mut proxies = Vec::new();

    for proxy in &config.proxies {
        match IpAddr::from_str(proxy) {
            Ok(proxy) => proxies.push(proxy),
            Err(_) => log::warn!("Ignoring invalid trusted proxy IP `{proxy}`"),
        }
    }

    if let Some(env_var) = &config.proxies_env
        && let Ok(value) = env::var(env_var)
    {
        for proxy in value
            .split(',')
            .map(str::trim)
            .filter(|proxy| !proxy.is_empty())
        {
            match IpAddr::from_str(proxy) {
                Ok(proxy) => proxies.push(proxy),
                Err(_) => log::warn!(
                    "Ignoring invalid trusted proxy IP `{proxy}` from environment variable {env_var}"
                ),
            }
        }
    }

    proxies.sort();
    proxies.dedup();
    proxies
}

#[cfg(test)]
mod tests {
    #[actix_web::test]
    async fn proxy_identity_uses_only_the_trusted_suffix() {
        use super::*;
        use actix_web::test::TestRequest;
        let mut security = SecurityConfig::default();
        security.trusted_proxies.proxies = vec!["127.0.0.1".into(), "::1".into()];
        let peer = "127.0.0.1:8000".parse().unwrap();
        let client: IpAddr = "192.0.2.1".parse().unwrap();
        for (name, value) in [
            ("x-forwarded-for", "203.0.113.9, 192.0.2.1, ::1"),
            (
                "forwarded",
                "for=203.0.113.9, For=192.0.2.1;proto=https, for=\"[::1]:443\"",
            ),
        ] {
            let req = TestRequest::default()
                .peer_addr(peer)
                .insert_header((name, value))
                .to_http_request();
            assert_eq!(request_client_ip(&req, &security), Some(client));
        }
        let req = TestRequest::default()
            .peer_addr(peer)
            .append_header(("x-forwarded-for", "203.0.113.9, 192.0.2.1"))
            .append_header(("x-forwarded-for", "::1"))
            .to_http_request();
        assert_eq!(request_client_ip(&req, &security), Some(client));
        for value in [
            "unknown, 192.0.2.1",
            "192.0.2.1,",
            "[::1]garbage",
            "\"192.0.2.1",
            "[::1]:oops",
        ] {
            let req = TestRequest::default()
                .peer_addr(peer)
                .insert_header(("x-forwarded-for", value))
                .to_http_request();
            assert_eq!(request_client_ip(&req, &security), Some(peer.ip()));
        }
        let req = TestRequest::default()
            .peer_addr(peer)
            .insert_header(("forwarded", "for=203.0.113.9"))
            .insert_header(("x-forwarded-for", "192.0.2.1"))
            .to_http_request();
        assert_eq!(request_client_ip(&req, &security), Some(peer.ip()));
        let req = TestRequest::default()
            .insert_header(("x-forwarded-for", "192.0.2.1"))
            .to_http_request();
        assert_eq!(request_client_ip(&req, &security), None);
        let req = TestRequest::default()
            .peer_addr("198.51.100.1:1".parse().unwrap())
            .insert_header(("x-forwarded-for", "192.0.2.1"))
            .to_http_request();
        assert_eq!(
            request_client_ip(&req, &security),
            Some("198.51.100.1".parse().unwrap())
        );
    }

    use super::{CorsSecurity, DEFAULT_ANON_CLIENT_HEADER_NAME, SecurityConfig, cors_middleware};
    use actix_web::{
        App, HttpResponse,
        http::{Method, header},
        test, web,
    };

    #[actix_web::test]
    async fn cors_explicit_allow_headers_still_allows_anon_client_header() {
        let security = SecurityConfig {
            cors: CorsSecurity {
                origins: vec!["https://app.example".to_owned()],
                allow_headers: vec!["content-type".to_owned()],
                ..CorsSecurity::default()
            },
            ..SecurityConfig::default()
        };

        let app = test::init_service(App::new().wrap(cors_middleware(&security)).route(
            "/items",
            web::get().to(|| async { HttpResponse::Ok().finish() }),
        ))
        .await;

        let response = test::call_service(
            &app,
            test::TestRequest::default()
                .method(Method::OPTIONS)
                .uri("/items")
                .insert_header((header::ORIGIN, "https://app.example"))
                .insert_header((header::ACCESS_CONTROL_REQUEST_METHOD, "GET"))
                .insert_header((
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    format!("content-type, {DEFAULT_ANON_CLIENT_HEADER_NAME}"),
                ))
                .to_request(),
        )
        .await;

        assert!(
            response.status().is_success(),
            "preflight should accept the anonymous client header"
        );
        let allow_headers = response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
            .and_then(|value| value.to_str().ok())
            .expect("preflight should advertise allowed headers")
            .to_ascii_lowercase();
        assert!(allow_headers.contains(DEFAULT_ANON_CLIENT_HEADER_NAME));
    }

    #[actix_web::test]
    async fn anonymous_client_middleware_keeps_the_error_response_shape() {
        let middleware = super::RequireAnonClient::new(
            header::HeaderName::from_static(DEFAULT_ANON_CLIENT_HEADER_NAME),
            "expected",
        );
        let app = test::init_service(App::new().wrap(middleware).route(
            "/items",
            web::get().to(|| async { HttpResponse::Ok().finish() }),
        ))
        .await;

        let denied =
            test::call_service(&app, test::TestRequest::get().uri("/items").to_request()).await;
        assert_eq!(denied.status(), actix_web::http::StatusCode::UNAUTHORIZED);
        let body: serde_json::Value = test::read_body_json(denied).await;
        assert_eq!(
            body,
            serde_json::json!({
                "code": "invalid_anon_client",
                "message": "Missing or invalid anonymous client key"
            })
        );

        let allowed = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/items")
                .insert_header((DEFAULT_ANON_CLIENT_HEADER_NAME, "expected"))
                .to_request(),
        )
        .await;
        assert_eq!(allowed.status(), actix_web::http::StatusCode::OK);
    }

    #[actix_web::test]
    async fn security_headers_middleware_emits_csp_and_permissions_policy() {
        let mut security = SecurityConfig::default();
        security.headers.content_type_options = true;
        security.headers.content_security_policy =
            Some("default-src 'self'; object-src 'none'".to_owned());
        security.headers.permissions_policy =
            Some("camera=(), microphone=(), geolocation=()".to_owned());
        security.headers.hsts = Some(super::super::Hsts {
            max_age_seconds: 31_536_000,
            include_subdomains: false,
        });

        let app = test::init_service(
            App::new()
                .wrap(super::security_headers_middleware(&security))
                .route(
                    "/items",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                ),
        )
        .await;

        let response =
            test::call_service(&app, test::TestRequest::get().uri("/items").to_request()).await;
        assert_eq!(response.status(), actix_web::http::StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("content-security-policy")
                .and_then(|value| value.to_str().ok()),
            Some("default-src 'self'; object-src 'none'")
        );
        assert_eq!(
            response
                .headers()
                .get("permissions-policy")
                .and_then(|value| value.to_str().ok()),
            Some("camera=(), microphone=(), geolocation=()")
        );
        assert_eq!(
            response
                .headers()
                .get("x-content-type-options")
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            response
                .headers()
                .get("strict-transport-security")
                .and_then(|value| value.to_str().ok()),
            Some("max-age=31536000")
        );
    }
}
