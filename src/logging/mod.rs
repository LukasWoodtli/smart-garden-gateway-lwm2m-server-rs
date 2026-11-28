// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

use tracing_subscriber::prelude::*;

pub mod console_fmt;
pub mod syslog_layer;

pub use console_fmt::PrefixedFields;
pub use syslog_layer::SyslogLayer;

/// Logs to syslog when started by systemd (`JOURNAL_STREAM` set), else to the console.
pub fn init() {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "lwm2mserver_rs=info".into());

    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    let syslog = if journal {
        SyslogLayer::try_new()
    } else {
        None
    };
    let suppress_fmt = journal && syslog.is_some();
    let fmt = tracing_subscriber::fmt::layer()
        .event_format(PrefixedFields::default())
        .with_filter(if suppress_fmt {
            tracing_subscriber::filter::LevelFilter::OFF
        } else {
            tracing_subscriber::filter::LevelFilter::TRACE
        });

    tracing_subscriber::registry()
        .with(env_filter)
        .with(syslog)
        .with(fmt)
        .init();
}
