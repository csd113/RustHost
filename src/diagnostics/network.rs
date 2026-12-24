//! What each listener is bound to, and whether it answers locally.

use std::{
    net::{SocketAddr, TcpStream},
    path::Path,
    time::Duration,
};

use super::report::{CheckStatus, Section};
use crate::{
    config::Config,
    runtime::{
        address,
        status::{ListenerRole, ListenerStatus, RuntimeStatus},
    },
    server::plan::ListenerPlan,
    tls::{self, CertificateSource},
};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(200);

pub struct ListenerRow {
    pub label: &'static str,
    pub address: String,
    pub state: &'static str,
    pub status: CheckStatus,
}

pub struct NetworkReport {
    pub listeners: Vec<ListenerRow>,
    pub checks: Section,
}

pub fn collect(config: &Config, status: &RuntimeStatus, data_dir: &Path) -> NetworkReport {
    let plans = ListenerPlan::for_config(config);
    let mut checks = Section::new("Network");
    let listeners = [
        ListenerRole::Http,
        ListenerRole::Redirect,
        ListenerRole::Https,
        ListenerRole::TorIngress,
    ]
    .into_iter()
    .map(|role| {
        plans.iter().find(|plan| plan.role == role).map_or_else(
            || ListenerRow {
                label: role.label(),
                address: "-".to_owned(),
                state: "off in settings",
                status: CheckStatus::NotRun,
            },
            |plan| inspect(plan, status.listener(role), &mut checks),
        )
    })
    .collect();
    push_certificate(&mut checks, config, data_dir);
    checks.not_run(
        "Public reachability is not tested; check DNS, firewall, NAT and public access separately",
    );
    NetworkReport { listeners, checks }
}

/// Connect at most once, and use the result for both the row and its check.
fn inspect(plan: &ListenerPlan, listener: &ListenerStatus, checks: &mut Section) -> ListenerRow {
    let label = plan.role.label();
    let (address, state, status) = match listener {
        ListenerStatus::Listening(bound) => match probe(*bound, CONNECT_TIMEOUT) {
            Ok(()) => {
                checks.pass(format!(
                    "{label} accepted a local TCP connection at {bound}"
                ));
                (bound.to_string(), "accepting", CheckStatus::Pass)
            }
            Err(error) => {
                checks.warn(format!(
                    "{label} is bound to {bound} but a local connection failed: {error}"
                ));
                (bound.to_string(), "bound, not answering", CheckStatus::Warn)
            }
        },
        ListenerStatus::Failed(reason) => {
            checks.fail(format!("{label} failed: {reason}"));
            (format!("({})", plan.requested), "failed", CheckStatus::Fail)
        }
        ListenerStatus::Inactive
        | ListenerStatus::Starting
        | ListenerStatus::Draining
        | ListenerStatus::Stopped => {
            checks.warn(format!(
                "{label} is not listening; {} is only the requested address",
                plan.requested
            ));
            (
                format!("({})", plan.requested),
                "not listening",
                CheckStatus::Warn,
            )
        }
    };
    ListenerRow {
        label,
        address,
        state,
        status,
    }
}

/// Open and close one TCP connection. Success proves only that the listener
/// accepts; it says nothing about certificates or outside access.
pub fn probe(bound: SocketAddr, timeout: Duration) -> std::io::Result<()> {
    TcpStream::connect_timeout(&address::reachable(bound), timeout).map(drop)
}

/// Describe the certificate startup selects for this configuration.
pub fn push_certificate(section: &mut Section, config: &Config, data_dir: &Path) {
    match CertificateSource::select(&config.tls) {
        None => section.not_run("HTTPS is disabled in settings"),
        Some(CertificateSource::Manual(manual)) => match tls::check_manual(manual, data_dir) {
            Ok(()) => section.pass("The manual certificate and private key load and match"),
            Err(error) => {
                section.fail(format!("The manual certificate cannot be used: {error}"));
            }
        },
        Some(CertificateSource::Acme(acme)) if acme.domains.is_empty() => {
            section.fail("[tls.acme] requires at least one domain in domains");
        }
        Some(CertificateSource::Acme(acme)) => section.pass(format!(
            "ACME is configured for {} domain(s); issuance is not tested here",
            acme.domains.len()
        )),
        Some(CertificateSource::SelfSigned) => {
            section.warn("HTTPS uses a self-signed development certificate");
        }
    }
}
