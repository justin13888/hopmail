//! Logs and traces.
//!
//! Every log line is structured (JSON by default) and carries the span fields of what it belongs
//! to: `session` for an SMTP session, `msg` for a message, `lease` for a handoff. Warnings and
//! errors carry a stable `kind` field (see [`kind`]) so alerts can match on it rather than on
//! message text. Addresses never appear; they're logged as keyed hashes.

use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

use tracing_subscriber::{EnvFilter, Layer};

use crate::config::{LogConfig, LogFormat, RefusalLevel, TelemetryConfig};

/// Whether `log.refusals` is `debug`; set once by [`init`].
static REFUSALS_AT_DEBUG: AtomicBool = AtomicBool::new(false);

/// The level SMTP refusals are logged at (`log.refusals`): `info` until [`init`] says otherwise.
pub fn refusal_level() -> RefusalLevel {
    if REFUSALS_AT_DEBUG.load(Ordering::Relaxed) {
        RefusalLevel::Debug
    } else {
        RefusalLevel::Info
    }
}

/// Stable values of the `kind` field on warnings and errors. Alert on these.
pub mod kind {
    /// The relay's spool or the drain's custody couldn't be written or synced.
    pub const SPOOL_IO: &str = "spool_io";
    /// A message that was answered `250`, or taken into custody, is gone.
    pub const LOST: &str = "lost";
    /// The state database failed.
    pub const STATE_DB: &str = "state_db";
    /// A message couldn't be sealed.
    pub const SEAL: &str = "seal";
    /// A message couldn't be opened (wrong key or corruption).
    pub const OPEN: &str = "open";
    /// A message was sealed to an unexpected key set.
    pub const PINNING: &str = "pinning";
    /// Downstream refused or failed a delivery.
    pub const DELIVERY: &str = "delivery";
    /// Mail went to a fallback mailbox: an alias, a target or an account is misconfigured.
    pub const FALLBACK: &str = "fallback";
    /// The link between relay and drain failed, or an offer didn't go through.
    pub const HANDOFF: &str = "handoff";
    /// A TLS certificate couldn't be loaded or reloaded.
    pub const TLS: &str = "tls";
    /// DNS lookups for authentication failed.
    pub const DNS: &str = "dns";
    /// `OpenID` Connect sign-in failed on the provider's side.
    pub const OIDC: &str = "oidc";
    /// A message has been queued longer than `max_age`.
    pub const QUEUE_AGE: &str = "queue_age";
    /// The queue is above its high-water mark and refusing new mail.
    pub const QUEUE_FULL: &str = "queue_full";
    /// A thread panicked. The process then aborts.
    pub const PANIC: &str = "panic";
    /// The Landlock sandbox isn't fully in force.
    pub const SANDBOX: &str = "sandbox";
    /// The memory limit is below what the config may need.
    pub const MEMORY: &str = "memory";
}

/// Keeps trace export alive; flushes on drop.
pub struct Guard {
    #[cfg(feature = "otlp")]
    provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        #[cfg(feature = "otlp")]
        if let Some(p) = self.provider.take() {
            let _ = p.shutdown();
        }
    }
}

/// Builds the log filter: `RUST_LOG` wins, then `-v`/`-q`, then the config's `level`.
pub fn filter(log: &LogConfig, verbosity: i8) -> Result<EnvFilter, String> {
    if let Ok(env) = std::env::var("RUST_LOG")
        && !env.is_empty()
    {
        return EnvFilter::try_new(env).map_err(|e| format!("RUST_LOG: {e}"));
    }
    let base = match verbosity {
        i8::MIN..=-2 => "error".to_owned(),
        -1 => "warn".to_owned(),
        0 => log.level.clone(),
        1 => "debug".to_owned(),
        _ => "trace".to_owned(),
    };
    // Dependencies are noisy at debug and below; keep them at info unless asked by name. A full
    // directive (`hickory_net=debug,info`) is taken as written.
    let bare_verbose = matches!(base.trim(), "debug" | "trace");
    let base = if bare_verbose {
        format!("info,hopmail={base},hopmail_core={base},hopmail_relay={base},hopmail_drain={base}")
    } else {
        base
    };
    EnvFilter::try_new(&base).map_err(|e| format!("log.level `{base}`: {e}"))
}

/// Installs the global subscriber and panic hook. Call once, first thing.
pub fn init(
    log: &LogConfig,
    telemetry: &TelemetryConfig,
    verbosity: i8,
    service: &str,
) -> Result<Guard, String> {
    let filter = filter(log, verbosity)?;
    REFUSALS_AT_DEBUG.store(log.refusals == RefusalLevel::Debug, Ordering::Relaxed);
    let fmt = match log.format {
        LogFormat::Json => tracing_subscriber::fmt::layer()
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .with_span_list(true)
            .with_target(true)
            .with_writer(std::io::stderr)
            .boxed(),
        LogFormat::Pretty => tracing_subscriber::fmt::layer()
            .with_target(true)
            .with_writer(std::io::stderr)
            .boxed(),
    };
    let registry = tracing_subscriber::registry().with(filter).with(fmt);

    #[cfg(feature = "otlp")]
    let guard = {
        let (layer, provider) = match &telemetry.otlp_endpoint {
            Some(endpoint) => {
                let (layer, provider) = otlp_layer(endpoint, telemetry.otlp_sample_ratio, service)?;
                (Some(layer), Some(provider))
            }
            None => (None, None),
        };
        registry.with(layer).try_init().map_err(|e| e.to_string())?;
        Guard { provider }
    };
    #[cfg(not(feature = "otlp"))]
    let guard = {
        let _ = service;
        registry.try_init().map_err(|e| e.to_string())?;
        if telemetry.otlp_endpoint.is_some() {
            tracing::warn!(
                kind = "config",
                "telemetry.otlp_endpoint is set but this binary was built without the `otlp` feature"
            );
        }
        Guard {}
    };

    install_panic_hook();
    Ok(guard)
}

#[cfg(feature = "otlp")]
fn otlp_layer<S>(
    endpoint: &str,
    ratio: Option<f64>,
    service: &str,
) -> Result<(impl Layer<S>, opentelemetry_sdk::trace::SdkTracerProvider), String>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_otlp::WithExportConfig as _;

    let endpoint = format!("{}/v1/traces", endpoint.trim_end_matches('/'));
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(endpoint)
        .build()
        .map_err(|e| format!("OTLP exporter: {e}"))?;
    let sampler = opentelemetry_sdk::trace::Sampler::ParentBased(Box::new(
        opentelemetry_sdk::trace::Sampler::TraceIdRatioBased(ratio.unwrap_or(1.0)),
    ));
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_sampler(sampler)
        .with_resource(
            opentelemetry_sdk::Resource::builder()
                .with_service_name(service.to_owned())
                .with_attribute(opentelemetry::KeyValue::new(
                    "service.version",
                    env!("CARGO_PKG_VERSION"),
                ))
                .build(),
        )
        .build();
    let layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("hopmail"));
    Ok((layer, provider))
}

/// Panics become one structured error line, so they're caught by the same alerts as errors.
/// Logs a panic's location, never its message: a message can carry whatever the panicking code
/// was holding (an address, a header, a key). No backtrace is captured either. With the release
/// profile's `panic = "abort"`, the process ends right after.
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()));
        if tracing::enabled!(tracing::Level::ERROR) {
            tracing::error!(kind = kind::PANIC, location, "panic");
        } else {
            let _ = writeln!(
                std::io::stderr(),
                "panic at {}",
                location.as_deref().unwrap_or("an unknown location")
            );
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbosity_overrides_the_configured_level() {
        // SAFETY of the assertion: RUST_LOG must be unset in the test environment for this to
        // be meaningful; when it is set the filter comes from it and this test is vacuous.
        if std::env::var_os("RUST_LOG").is_some() {
            return;
        }
        let log = LogConfig::default();
        assert_eq!(filter(&log, 0).unwrap().to_string(), "info");
        assert!(
            filter(&log, 1)
                .unwrap()
                .to_string()
                .contains("hopmail_relay=debug")
        );
        assert_eq!(filter(&log, -2).unwrap().to_string(), "error");
        let debug = LogConfig {
            level: "debug".into(),
            ..LogConfig::default()
        };
        let f = filter(&debug, 0).unwrap().to_string();
        assert!(
            f.contains("hopmail_drain=debug") && f.contains("info"),
            "{f}"
        );
        let exact = LogConfig {
            level: "hickory_net=debug,warn".into(),
            ..LogConfig::default()
        };
        assert_eq!(
            filter(&exact, 0).unwrap().to_string(),
            "hickory_net=debug,warn"
        );
        let bad = LogConfig {
            level: "info,=[".into(),
            ..LogConfig::default()
        };
        assert!(filter(&bad, 0).is_err());
    }
}
