// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

use lwm2mserver_rs::{app, config::Config, error::Error, logging};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    logging::init();
    let cfg = match Config::from_args() {
        Ok(cfg) => cfg,
        Err(Error::Cli(e)) => e.exit(),
        Err(e) => return Err(anyhow::anyhow!("{e}")),
    };
    app::run(cfg).await
}
