use std::{
    sync::{Arc, RwLock},
    time::{Instant, SystemTime},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};

use super::solana::{
    ARIO_ANT_PROGRAM_ID, ARIO_ARNS_PROGRAM_ID, ARIO_CORE_PROGRAM_ID, ARIO_GAR_PROGRAM_ID,
};

#[derive(Default, Clone, Copy)]
pub struct Metrics {
    pub epoch: u64,
    pub pending: usize,
    pub completed: usize,
    pub failures: usize,
    pub last_cycle: i64,
}

#[derive(Clone)]
pub struct ObserverHttp {
    wallet: String,
    identities: usize,
    live: bool,
    started: Instant,
    metrics: Arc<RwLock<Metrics>>,
    pub(super) cranker: Arc<parking_lot::Mutex<super::cranker::CrankerStatus>>,
    report: Arc<RwLock<Option<Bytes>>>,
}

impl ObserverHttp {
    pub fn new(wallet: String, identities: usize, live: bool) -> Self {
        Self {
            wallet,
            identities,
            live,
            started: Instant::now(),
            metrics: Arc::default(),
            cranker: Arc::default(),
            report: Arc::default(),
        }
    }

    pub fn update(&self, metrics: Metrics) {
        *self.metrics.write().unwrap() = metrics;
    }

    pub fn publish(&self, report: Vec<u8>) {
        *self.report.write().unwrap() = Some(report.into());
    }

    pub fn router(self) -> Router {
        Router::new()
            .route(
                "/",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "/ar-io/observer/reports/current")],
                    )
                }),
            )
            .route("/ar-io/observer/healthcheck", get(health))
            .route("/ar-io/observer/info", get(info))
            .route("/ar-io/observer/reports/current", get(current))
            .route("/ar-io/observer/metrics", get(metrics))
            .with_state(self)
    }
}

async fn health(State(state): State<ObserverHttp>) -> Json<Value> {
    Json(
        json!({ "uptime": state.started.elapsed().as_secs_f64(), "date": crate::server::iso_utc_date(SystemTime::now()).ok(), "message": "Welcome to the Permaweb.", "cranker": &*state.cranker.lock() }),
    )
}

async fn info(State(state): State<ObserverHttp>) -> Json<Value> {
    Json(
        json!({ "wallet": state.wallet, "identities": state.identities, "programIds": {
        "core": ARIO_CORE_PROGRAM_ID.to_string(), "gar": ARIO_GAR_PROGRAM_ID.to_string(),
        "arns": ARIO_ARNS_PROGRAM_ID.to_string(), "ant": ARIO_ANT_PROGRAM_ID.to_string(),
    }, "reportSink": if state.live { "live" } else { "dry-run" } }),
    )
}

async fn current(State(state): State<ObserverHttp>) -> Response {
    match state.report.read().unwrap().clone() {
        Some(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        None => (
            StatusCode::ACCEPTED,
            Json(json!({"message":"Report pending"})),
        )
            .into_response(),
    }
}

async fn metrics(State(state): State<ObserverHttp>) -> impl IntoResponse {
    let m = *state.metrics.read().unwrap();
    let mut body = String::new();
    for (name, value) in [
        ("identities", state.identities as u64),
        ("epoch", m.epoch),
        ("pending", m.pending as u64),
        ("completed", m.completed as u64),
        ("failures", m.failures as u64),
        ("last_cycle_timestamp_seconds", m.last_cycle as u64),
    ] {
        body.push_str(&format!(
            "# TYPE observer_{name} gauge\nobserver_{name} {value}\n"
        ));
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn routes_publish_current_report_and_metrics() -> anyhow::Result<()> {
        let state = ObserverHttp::new("wallet".into(), 26, true);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let router = state.clone().router();
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let client = super::super::assessor::client()?;
        let root = client.get(&base).send().await?;
        assert_eq!(root.status(), StatusCode::FOUND);
        assert_eq!(
            root.headers()[header::LOCATION],
            "/ar-io/observer/reports/current"
        );
        let get = |path: &str| client.get(format!("{base}/ar-io/observer/{path}")).send();
        let pending = get("reports/current").await?;
        assert_eq!(pending.status(), StatusCode::ACCEPTED);
        assert_eq!(pending.json::<Value>().await?["message"], "Report pending");
        let info = get("info").await?.json::<Value>().await?;
        assert_eq!(info["wallet"], "wallet");
        assert_eq!(info["identities"], 26);
        assert_eq!(info["reportSink"], "live");
        assert_eq!(
            get("healthcheck").await?.json::<Value>().await?["message"],
            "Welcome to the Permaweb."
        );
        state.publish(br#"{"epochIndex":5}"#.to_vec());
        state.update(Metrics {
            epoch: 5,
            ..Default::default()
        });
        assert_eq!(
            get("reports/current").await?.json::<Value>().await?["epochIndex"],
            5
        );
        assert!(
            get("metrics")
                .await?
                .text()
                .await?
                .contains("observer_epoch 5\n")
        );
        server.abort();
        Ok(())
    }
}
