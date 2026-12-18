//! Axum owns the socket, TLS, HTTP/2 and draining for EON applications.
//!
//! Existing macro and native handlers use worker-local, non-Send services.
//! Run those services in-process with bounded dispatch and streaming in both
//! directions. No loopback connection, forwarded peer header or second port.
use actix_http::{Request as LegacyRequest, error::PayloadError};
use actix_service::{IntoServiceFactory, Service, ServiceFactory};
use actix_web::{
    body::{BodySize, MessageBody},
    dev::{AppConfig, ServiceResponse},
};
use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request, State},
    response::{IntoResponse, Response},
};
use futures_util::{StreamExt, stream};
use http::{StatusCode, header};
use std::{
    future::{Future, poll_fn},
    io,
    net::{SocketAddr, TcpListener},
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Semaphore, mpsc, oneshot};

/// Bound application. Start polling only after registering the instance.
pub struct Application {
    /// Actual listening addresses, including ephemeral ports.
    pub addresses: Vec<SocketAddr>,
    /// Handle for the parent process watcher.
    pub handle: Shutdown,
    /// Completes after shutdown.
    pub server: Pin<Box<dyn Future<Output = io::Result<()>>>>,
}

/// Lifecycle control for the selected listener.
#[derive(Clone)]
pub enum Shutdown {
    /// Axum graceful drain.
    Axum(axum_server::Handle<SocketAddr>),
    /// Compatibility listener.
    Actix(actix_web::dev::ServerHandle),
}
impl Shutdown {
    /// Stop accepting connections, then drain in-flight work.
    pub async fn stop(&self) {
        match self {
            Self::Axum(h) => h.graceful_shutdown(Some(Duration::from_secs(30))),
            Self::Actix(h) => h.stop(true).await,
        }
    }
}

struct Job {
    request: Request,
    peer: SocketAddr,
    reply: oneshot::Sender<Response>,
}
struct Dispatch {
    workers: Vec<mpsc::Sender<Job>>,
    next: AtomicUsize,
}
async fn route(
    State(pool): State<Arc<Dispatch>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let (reply, result) = oneshot::channel();
    let mut job = Job {
        request,
        peer,
        reply,
    };
    let first = pool.next.fetch_add(1, Ordering::Relaxed);
    for i in 0..pool.workers.len() {
        let worker = &pool.workers[first.wrapping_add(i) % pool.workers.len()];
        match worker.try_send(job) {
            Ok(()) => {
                return result
                    .await
                    .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response());
            }
            Err(e) => job = e.into_inner(),
        }
    }
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

fn translate(request: Request, peer: SocketAddr) -> Option<LegacyRequest> {
    use actix_web::http::{
        Method, Version,
        header::{HeaderName, HeaderValue},
    };
    let (parts, body) = request.into_parts();
    let mut req = LegacyRequest::new();
    let head = req.head_mut();
    head.peer_addr = Some(peer);
    head.method = Method::from_bytes(parts.method.as_str().as_bytes()).ok()?;
    head.uri = parts.uri.to_string().parse().ok()?;
    head.version = match parts.version {
        http::Version::HTTP_2 => Version::HTTP_2,
        http::Version::HTTP_10 => Version::HTTP_10,
        _ => Version::HTTP_11,
    };
    for (name, value) in &parts.headers {
        head.headers.append(
            HeaderName::from_bytes(name.as_str().as_bytes()).ok()?,
            HeaderValue::from_bytes(value.as_bytes()).ok()?,
        );
    }
    if !parts.headers.contains_key(header::HOST)
        && let Some(host) = parts.uri.authority()
    {
        head.headers.insert(
            actix_web::http::header::HOST,
            HeaderValue::from_str(host.as_str()).ok()?,
        );
    }
    *req.payload() = actix_http::Payload::Stream {
        payload: Box::pin(
            body.into_data_stream()
                .map(|r| r.map_err(|_| PayloadError::Incomplete(None))),
        ),
    };
    Some(req)
}

async fn forward<B: MessageBody + 'static>(
    response: actix_web::HttpResponse<B>,
    reply: oneshot::Sender<Response>,
) {
    let mut out = Response::builder().status(response.status().as_u16());
    for (name, value) in response.headers() {
        // Hyper owns transport framing. Keep all end-to-end values, including repeated Set-Cookie.
        if !matches!(
            name.as_str(),
            "transfer-encoding" | "connection" | "keep-alive" | "upgrade"
        ) {
            out = out.header(name.as_str(), value.as_bytes());
        }
    }
    let sized = response
        .headers()
        .contains_key(actix_web::http::header::CONTENT_LENGTH);
    let body = response.into_body();
    if let BodySize::Sized(size) = body.size()
        && !sized
    {
        out = out.header(header::CONTENT_LENGTH, size);
    }
    let body = match body.try_into_bytes() {
        Ok(bytes) => {
            if let Ok(res) = out.body(Body::from(bytes)) {
                let _ = reply.send(res);
            }
            return;
        }
        Err(stream) => stream,
    };
    let (send, receive) = mpsc::channel::<io::Result<bytes::Bytes>>(4);
    let chunks = stream::unfold(
        receive,
        |mut rx| async move { rx.recv().await.map(|c| (c, rx)) },
    );
    let Ok(res) = out.body(Body::from_stream(chunks)) else {
        return;
    };
    if reply.send(res).is_err() {
        return;
    }
    let mut body = Box::pin(body);
    loop {
        tokio::select! {
            () = send.closed() => break,
            chunk = poll_fn(|cx| body.as_mut().poll_next(cx)) => match chunk {
                None => break,
                Some(Ok(bytes)) => if send.send(Ok(bytes)).await.is_err() { break; },
                Some(Err(_)) => { let _ = send.send(Err(io::Error::other("body stream failed"))).await; break; }
            }
        }
    }
}

async fn interrupt() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        let mut quit = signal(SignalKind::quit())?;
        tokio::select! {
            _ = term.recv() => Ok(()),
            _ = quit.recv() => Ok(()),
            result = tokio::signal::ctrl_c() => result,
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

/// Bind an EON application factory, sharing the same handlers for both transports.
pub async fn bind<F, I, S, B>(
    addr: &str,
    workers: Option<usize>,
    tls: Option<rustls::ServerConfig>,
    factory: F,
) -> io::Result<Application>
where
    F: Fn() -> I + Send + Clone + 'static,
    I: IntoServiceFactory<S, LegacyRequest>,
    S: ServiceFactory<
            LegacyRequest,
            Config = AppConfig,
            Error = actix_web::Error,
            Response = ServiceResponse<B>,
        > + 'static,
    S::Service: 'static,
    S::InitError: std::fmt::Debug,
    <S::Service as Service<LegacyRequest>>::Future: 'static,
    B: MessageBody + 'static,
{
    let backend = std::env::var("VSR_HTTP_BACKEND").unwrap_or_else(|_| "axum".into());
    let scheme = if tls.is_some() { "https" } else { "http" };
    if workers == Some(0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "worker count must be positive",
        ));
    }
    if backend == "actix" {
        let mut server = actix_web::HttpServer::new(factory);
        if let Some(n) = workers {
            server = server.workers(n);
        }
        let bound = match tls {
            Some(cfg) => server.bind_rustls_0_23(addr, cfg)?,
            None => server.bind(addr)?,
        };
        let addresses = bound.addrs();
        let server = bound.run();
        log::info!("Server listening on {scheme}://{addr} (Actix)");
        return Ok(Application {
            addresses,
            handle: Shutdown::Actix(server.handle()),
            server: Box::pin(server),
        });
    }
    if backend != "axum" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VSR_HTTP_BACKEND must be axum or actix",
        ));
    }
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let secure = tls.is_some();
    let count =
        workers.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from));
    let mut pool = Vec::new();
    for index in 0..count {
        let (sender, mut inbox) = mpsc::channel::<Job>(64);
        let (ready, started) = oneshot::channel();
        let make = factory.clone();
        std::thread::Builder::new().name(format!("vsr-handler-{index}")).spawn(move || {
            actix_web::rt::System::new().block_on(async move {
                // AppConfig exposes no public constructor for an external transport.
                let config = AppConfig::__priv_test_new(secure, address.to_string(), address);
                let Ok(service) = make().into_factory().new_service(config).await else { return; };
                let service = Rc::new(service);
                let slots = Arc::new(Semaphore::new(128));
                let _ = ready.send(());
                while let Some(Job {request, peer, mut reply}) = inbox.recv().await {
                    let Ok(permit) = slots.clone().acquire_owned().await else { break; };
                    if reply.is_closed() { continue; }
                    let Some(req) = translate(request, peer) else {
                        let _ = reply.send(StatusCode::BAD_REQUEST.into_response());
                        continue;
                    };
                    if poll_fn(|cx| service.poll_ready(cx)).await.is_err() { continue; }
                    let service = service.clone();
                    actix_web::rt::spawn(async move {
                        let _permit = permit;
                        tokio::select! {
                            () = reply.closed() => (),
                            result = service.call(req) => match result {
                                Ok(res) => forward(res.into_parts().1, reply).await,
                                Err(e) => forward(actix_web::HttpResponse::from_error(e), reply).await,
                            }
                        }
                    });
                }
            });
        })?;
        started
            .await
            .map_err(|_| io::Error::other("application worker initialization failed"))?;
        pool.push(sender);
    }
    let dispatch = Arc::new(Dispatch {
        workers: pool,
        next: AtomicUsize::new(0),
    });
    let app = Router::new()
        .fallback(route)
        .with_state(dispatch)
        .into_make_service_with_connect_info::<SocketAddr>();
    let control = axum_server::Handle::new();
    let handle = Shutdown::Axum(control.clone());
    let drain = handle.clone();
    let serve: Pin<Box<dyn Future<Output = io::Result<()>>>> = if let Some(mut config) = tls {
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(config));
        Box::pin(
            axum_server::from_tcp_rustls(listener, tls)?
                .handle(control)
                .serve(app),
        )
    } else {
        Box::pin(axum_server::from_tcp(listener)?.handle(control).serve(app))
    };
    let server = Box::pin(async move {
        let mut serve = serve;
        tokio::select! {
            result = &mut serve => result,
            result = interrupt() => { result?; drain.stop().await; serve.await }
        }
    });
    log::info!("Server listening on {scheme}://{address} (Axum)");
    Ok(Application {
        addresses: vec![address],
        handle,
        server,
    })
}
