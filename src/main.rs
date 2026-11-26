use std::time::Duration;

use persona_guard::{api, config::Config, db, retention, AppState};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

/// After a shutdown signal, in-flight requests and workers get this long before the process
/// exits anyway. Keep it below the orchestrator's kill timeout (`docker stop` waits 10s by
/// default; docker-compose.yml sets `stop_grace_period` to 30s).
const DRAIN_TIMEOUT: Duration = Duration::from_secs(25);

/// Resolves on Ctrl+C or, on Unix, SIGTERM — the signal `docker stop` and Kubernetes send.
/// Without the SIGTERM branch a process running as PID 1 ignores the signal and is SIGKILLed
/// after the grace period.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received, draining");
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = Config::from_env()?;
    // Before anything can touch a token: jsonwebtoken fixes its crypto backend on first use.
    persona_guard::jwt_crypto::install();
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&cfg.database_url)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    db::seed_rules(&pool).await?;
    retention::spawn(pool.clone());

    // Company SSO: build the verifier (bad CA file or URL fails startup) and fetch the signing
    // keys once, so a wrong address shows up in the log now rather than as a login error later.
    let oidc = match cfg.oidc.clone() {
        Some(c) => {
            let o = std::sync::Arc::new(persona_guard::oidc::Oidc::new(c)?);
            o.warm().await;
            Some(o)
        }
        None => None,
    };
    if oidc.is_some() && !cfg.jwt_secret.is_empty() {
        tracing::warn!(
            "both OIDC and JWT_SECRET are set: HS256 shared-secret tokens are still accepted; \
             unset JWT_SECRET once company SSO works"
        );
    }

    let state = AppState {
        pool,
        jwt_secret: cfg.jwt_secret,
        oidc,
        retention_days: cfg.retention_days,
        webhook_url: cfg.webhook_url,
        alert_min_level: cfg.alert_min_level,
        alert_detail: cfg.alert_detail,
        alert_verdict: cfg.alert_verdict,
        verdict_quorum: cfg.verdict_quorum,
        reports_per_hour: cfg.reports_per_hour,
        http: persona_guard::notify::http_client(),
        queue_wake: Default::default(),
        provisioning: persona_guard::provision::Provisioning::new(
            cfg.auto_provision,
            Duration::from_secs(cfg.user_sync_ttl_secs),
        ),
        domain_checker: cfg.domain_checks.then(|| {
            std::sync::Arc::new(match &cfg.rdap_relay_url {
                Some(relay) => persona_guard::domaincheck::Checker::via_relay(relay.clone()),
                None => persona_guard::domaincheck::Checker::new(cfg.rdap_bootstrap_url.clone()),
            })
        }),
    };
    if state.domain_checker.is_none() {
        tracing::info!("DOMAIN_CHECKS=false: registry lookups disabled, stored answers only");
    } else if let Some(relay) = &cfg.rdap_relay_url {
        tracing::info!(%relay, "registry lookups go through the RDAP relay");
    }
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut workers =
        persona_guard::queue::spawn_workers(state.clone(), cfg.eval_workers, stop_rx.clone());
    // Re-ask registries about domains that were undecided (no-op when DOMAIN_CHECKS=false).
    persona_guard::domaincheck::spawn_rechecks(state.clone());
    if state.webhook_url.is_some() {
        workers.push(persona_guard::notify::spawn_deliverer(
            state.clone(),
            stop_rx.clone(),
        ));
    }

    let listener = tokio::net::TcpListener::bind(&cfg.bind_addr).await?;
    tracing::info!(addr = %cfg.bind_addr, "listening");
    let server = axum::serve(listener, api::router(state)).with_graceful_shutdown(async move {
        shutdown_signal().await;
        // Workers stop claiming new jobs; the one in progress is finished.
        let _ = stop_tx.send(true);
    });

    // Requests get a deadline too: one stuck client must not hold the process up forever.
    let mut stop_seen = stop_rx.clone();
    let deadline = async move {
        let _ = stop_seen.wait_for(|stopped| *stopped).await;
        tokio::time::sleep(DRAIN_TIMEOUT).await;
    };
    tokio::select! {
        result = server => result?,
        _ = deadline => tracing::warn!("requests still open after {DRAIN_TIMEOUT:?}, exiting anyway"),
    }

    let drain = async {
        for worker in workers {
            let _ = worker.await;
        }
    };
    if tokio::time::timeout(DRAIN_TIMEOUT, drain).await.is_err() {
        tracing::warn!(
            "workers still busy after {DRAIN_TIMEOUT:?}; the stale-lease rule recovers their jobs"
        );
    }
    tracing::info!("stopped");
    Ok(())
}
