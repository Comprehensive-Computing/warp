//! Warpgate 0.31+ terminal authorization. Only the per-launch state and
//! callback address travel in the fragment. The browser POSTs the result.
use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    time,
};
use tower_http::cors::CorsLayer;
use uuid::Uuid;

use super::LoginUi;

pub(super) struct Grant {
    pub token: HeaderValue,
    pub id: Uuid,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Message {
    Probe {
        state: Uuid,
    },
    Result {
        state: Uuid,
        token: Option<String>,
        token_id: Option<Uuid>,
        error: Option<String>,
    },
}

struct Pending {
    host: String,
    origins: Vec<HeaderValue>,
    state: Uuid,
    probed: watch::Sender<bool>,
    reply: Option<oneshot::Sender<Option<Grant>>>,
}

async fn receive(
    State(pending): State<Arc<Mutex<Pending>>>,
    headers: HeaderMap,
    Json(message): Json<Message>,
) -> Result<Json<Value>, StatusCode> {
    let mut pending = pending
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if headers
        .get(header::HOST)
        .is_none_or(|host| host != &pending.host)
        || !headers
            .get(header::ORIGIN)
            .is_some_and(|o| pending.origins.contains(o))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    match message {
        Message::Probe { state } if state == pending.state => {
            pending.probed.send_replace(true);
        }
        Message::Result {
            state,
            token,
            token_id,
            error,
        } if state == pending.state && *pending.probed.borrow() => {
            let grant = match (token, token_id, error.as_deref()) {
                (None, None, Some("denied")) => None,
                (Some(secret), Some(id), None)
                    if !secret.is_empty() && secret.bytes().all(|b| b.is_ascii_graphic()) =>
                {
                    let mut token =
                        HeaderValue::from_str(&secret).map_err(|_| StatusCode::BAD_REQUEST)?;
                    token.set_sensitive(true);
                    Some(Grant { token, id })
                }
                _ => return Err(StatusCode::BAD_REQUEST),
            };
            pending
                .reply
                .take()
                .ok_or(StatusCode::GONE)?
                .send(grant)
                .map_err(|_| StatusCode::GONE)?;
        }
        _ => return Err(StatusCode::FORBIDDEN),
    }
    Ok(Json(json!({})))
}

fn router(pending: Pending) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(pending.origins.clone())
        .allow_methods([Method::POST])
        .allow_headers([header::CONTENT_TYPE])
        .allow_private_network(true);
    Router::new()
        .route("/callback", post(receive))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(cors)
        .with_state(Arc::new(Mutex::new(pending)))
}

fn login_url(origin: &str, host: &str, state: Uuid) -> String {
    let params = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("app", "warp")
        .append_pair("redirect_uri", &format!("http://{host}/callback"))
        .append_pair("state", &state.to_string())
        .finish();
    format!("{origin}/@warpgate#/authorize-terminal?{params}")
}

pub(super) async fn authorize(
    ui: &mut dyn LoginUi,
    origin: &str,
    origins: Vec<HeaderValue>,
) -> Result<Grant> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .context("Could not listen on loopback for Warpgate authorization")?;
    let host = listener.local_addr()?.to_string();
    let state = Uuid::new_v4();
    let (reply, mut result) = oneshot::channel();
    let (probed, mut connected) = watch::channel(false);
    let app = router(Pending {
        host: host.clone(),
        origins,
        state,
        probed,
        reply: Some(reply),
    });
    let title = format!("Sign in to {origin}");
    let check = format!("Check that warp shows {host} in your browser before approving.");
    ui.message(&title, &check)?;
    open::that_detached(login_url(origin, &host, state))
        .context("Could not open your default browser. Try --browser managed")?;

    let (stop, stopped) = oneshot::channel();
    let mut server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
    });
    let mut poll = time::interval(Duration::from_millis(100));
    let deadline = time::sleep(Duration::from_secs(300));
    tokio::pin!(deadline);
    let mut reached = false;
    let grant = loop {
        tokio::select! {
            biased;
            message = &mut result => break message.context("Login listener stopped")?,
            _ = &mut deadline => bail!("Browser approval timed out. Try --browser managed."),
            changed = connected.changed(), if !reached => {
                changed.context("Login listener stopped")?;
                reached = true;
                ui.message(&title, &format!("Browser connected.\n{check}"))?;
            }
            _ = poll.tick() => ui.wait_for_login(Duration::ZERO)?,
        }
    };
    // Warpgate rolls the approval back if it doesn't receive the 2xx response.
    let _ = stop.send(());
    let _ = time::timeout(Duration::from_secs(1), &mut server).await;
    grant.context("Warpgate authorization was denied")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    const ORIGIN: &str = "https://gate.example:8888";
    const HOST: &str = "127.0.0.1:12345";

    fn setup(state: Uuid) -> (Router, oneshot::Receiver<Option<Grant>>) {
        let (reply, rx) = oneshot::channel();
        (
            router(Pending {
                host: HOST.into(),
                origins: vec![HeaderValue::from_static(ORIGIN)],
                state,
                probed: watch::channel(false).0,
                reply: Some(reply),
            }),
            rx,
        )
    }

    async fn send(app: &Router, origin: &str, host: &str, body: Value) -> StatusCode {
        let req = Request::post("/callback")
            .header(header::HOST, host)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        app.clone().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn browser_preflight_and_redirect() {
        let state = Uuid::new_v4();
        let (app, _) = setup(state);
        let url = login_url(ORIGIN, HOST, state);
        let query = url
            .strip_prefix("https://gate.example:8888/@warpgate#/authorize-terminal?")
            .unwrap();
        let fields = url::form_urlencoded::parse(query.as_bytes())
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(fields["redirect_uri"], "http://127.0.0.1:12345/callback");
        assert_eq!(fields["state"], state.to_string());
        assert_eq!(fields["app"], "warp");
        let req = Request::builder()
            .method(Method::OPTIONS)
            .uri("/callback")
            .header(header::ORIGIN, ORIGIN)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type")
            .header("access-control-request-private-network", "true")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(req).await.unwrap();
        assert!(response.status().is_success());
        assert_eq!(response.headers()["access-control-allow-origin"], ORIGIN);
        assert_eq!(
            response.headers()["access-control-allow-private-network"],
            "true"
        );
        assert_eq!(response.headers()["access-control-allow-methods"], "POST");
    }

    #[tokio::test]
    async fn approval_requires_matching_origin_host_state_and_probe_and_is_single_use() {
        let state = Uuid::new_v4();
        let id = Uuid::new_v4();
        let (app, rx) = setup(state);
        let probe = json!({"type":"probe","state":state});
        let result = json!({"type":"result","state":state,"token":"test-only","token_id":id});
        assert_eq!(
            send(&app, ORIGIN, HOST, result.clone()).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&app, "https://other.example", HOST, probe.clone()).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&app, ORIGIN, "other.example", probe.clone()).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(send(&app, ORIGIN, HOST, probe).await, StatusCode::OK);
        let mut bad = result.clone();
        bad["state"] = json!(Uuid::new_v4());
        assert_eq!(send(&app, ORIGIN, HOST, bad).await, StatusCode::FORBIDDEN);
        assert_eq!(
            send(&app, ORIGIN, HOST, result.clone()).await,
            StatusCode::OK
        );
        let grant = rx.await.unwrap().unwrap();
        assert_eq!(grant.id, id);
        assert!(grant.token.is_sensitive());
        assert_eq!(grant.token, "test-only");
        assert_eq!(send(&app, ORIGIN, HOST, result).await, StatusCode::GONE);
    }

    #[tokio::test]
    async fn browser_can_deny() {
        let state = Uuid::new_v4();
        let (app, rx) = setup(state);
        let probe = json!({"type":"probe","state":state});
        let denied = json!({"type":"result","state":state,"error":"denied"});
        assert_eq!(send(&app, ORIGIN, HOST, probe).await, StatusCode::OK);
        assert_eq!(send(&app, ORIGIN, HOST, denied).await, StatusCode::OK);
        assert!(rx.await.unwrap().is_none());
    }
}
