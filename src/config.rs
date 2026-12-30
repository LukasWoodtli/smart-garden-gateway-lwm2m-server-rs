// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;

use crate::error::{Error, Result};

#[derive(Parser)]
#[command(about = "LWM2M/CoAP gateway with bootstrap support")]
struct Cli {
    /// Network interface for CoAP traffic (e.g. ppp0)
    interface: String,

    /// Bind the CoAP socket to the interface via SO_BINDTODEVICE
    #[arg(long)]
    bind_to_device: bool,

    /// CoAP URI of this server advertised to devices during bootstrap
    #[arg(long, default_value = "coap://[fc00::6:100:0:0]")]
    server_uri: String,

    /// UDP port to listen on
    #[arg(long, default_value_t = 20017)]
    port: u16,

    /// JSON file containing the network key (hex field "network_key")
    #[arg(
        long,
        default_value = "/var/lib/lemonbeatd/Network_management/Network_key.json"
    )]
    lb_key_file: PathBuf,

    /// Directories containing IPSO object definition XML files
    #[arg(long, num_args = 0.., value_name = "DIR")]
    ipso_directories: Vec<PathBuf>,

    /// Folder for state storage (default: working directory)
    #[arg(long, value_name = "DIR")]
    state_storage: Option<PathBuf>,

    /// Never request MAC-layer encryption: leave the IPv6 traffic class
    /// untouched on all sent packets
    #[arg(long)]
    no_encryption: bool,
}

pub struct Config {
    /// UDP bind address derived from --port (always [::]:port).
    pub coap_bind_addr: SocketAddr,

    /// Interface to bind the socket to via SO_BINDTODEVICE; set when --bind-to-device is given.
    pub coap_interface: Option<String>,

    /// Server CoAP URI written to devices during bootstrap (from --server-uri).
    pub server_uri: String,

    /// Raw network key bytes loaded from --lb-key-file.
    pub network_key: Vec<u8>,

    /// Directories to scan for IPSO object definition XML files (from --ipso-directories).
    pub ipso_directories: Vec<std::path::PathBuf>,

    /// Never set the IPv6 traffic class on sent packets (from --no-encryption).
    pub no_encryption: bool,

    /// Folder for persisted state (from --state-storage, default: working directory).
    pub state_storage: PathBuf,
}

impl Config {
    pub fn from_args() -> Result<Self> {
        Self::parse_from(std::env::args_os())
    }

    /// Like [`Config::from_args`], but with the given arguments. The first one is the program name.
    ///
    /// Invalid arguments, `--help`, and `--version` give [`Error::Cli`]. Call
    /// [`clap::Error::exit`] on it to print the message and exit like a CLI.
    pub fn parse_from<I, T>(args: I) -> Result<Self>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let cli = Cli::try_parse_from(args)?;

        let coap_bind_addr = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, cli.port));
        let coap_interface = cli.bind_to_device.then_some(cli.interface);
        let network_key = load_network_key(&cli.lb_key_file)?;

        Ok(Config {
            coap_bind_addr,
            coap_interface,
            server_uri: cli.server_uri,
            network_key,
            ipso_directories: cli.ipso_directories,
            no_encryption: cli.no_encryption,
            state_storage: cli.state_storage.unwrap_or_else(|| PathBuf::from(".")),
        })
    }
}

fn load_network_key(path: &PathBuf) -> Result<Vec<u8>> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| Error::Config(format!("cannot read {}: {e}", path.display())))?;
    let json: serde_json::Value = serde_json::from_str(&content)?;
    let hex_str = json["network_key"].as_str().ok_or_else(|| {
        Error::Config("\"network_key\" missing or not a string in key file".into())
    })?;
    decode_hex(hex_str).map_err(|e| Error::Config(format!("invalid hex in network_key: {e}")))
}

fn decode_hex(s: &str) -> std::result::Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    struct KeyFile {
        _tmp: TempDir,
        path: PathBuf,
    }

    fn key_file(content: &str) -> KeyFile {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("Network_key.json");
        std::fs::write(&path, content).unwrap();
        KeyFile { _tmp: tmp, path }
    }

    fn parse(extra_args: &[&str]) -> Result<Config> {
        let key = key_file(r#"{"network_key": "00ff10"}"#);
        let mut args = vec![
            "lwm2mserver-rs",
            "ppp0",
            "--lb-key-file",
            key.path.to_str().unwrap(),
        ];
        args.extend_from_slice(extra_args);
        Config::parse_from(args)
    }

    #[test]
    fn default_bind_addr_uses_port_20017() {
        let cfg = parse(&[]).unwrap();

        assert_eq!(cfg.coap_bind_addr, "[::]:20017".parse().unwrap());
    }

    #[test]
    fn port_sets_bind_addr() {
        let cfg = parse(&["--port", "5683"]).unwrap();

        assert_eq!(cfg.coap_bind_addr, "[::]:5683".parse().unwrap());
    }

    #[test]
    fn interface_is_not_bound_by_default() {
        let cfg = parse(&[]).unwrap();

        assert_eq!(cfg.coap_interface, None);
    }

    #[test]
    fn bind_to_device_binds_interface() {
        let cfg = parse(&["--bind-to-device"]).unwrap();

        assert_eq!(cfg.coap_interface.as_deref(), Some("ppp0"));
    }

    #[test]
    fn default_server_uri() {
        let cfg = parse(&[]).unwrap();

        assert_eq!(cfg.server_uri, "coap://[fc00::6:100:0:0]");
    }

    #[test]
    fn server_uri_is_set() {
        let cfg = parse(&["--server-uri", "coap://[::1]"]).unwrap();

        assert_eq!(cfg.server_uri, "coap://[::1]");
    }

    #[test]
    fn network_key_is_loaded_from_key_file() {
        let cfg = parse(&[]).unwrap();

        assert_eq!(cfg.network_key, vec![0x00, 0xff, 0x10]);
    }

    #[test]
    fn missing_interface_is_cli_error() {
        let result = Config::parse_from(["lwm2mserver-rs"]);

        assert!(matches!(result, Err(Error::Cli(_))));
    }

    #[test]
    fn unknown_argument_is_cli_error() {
        let result = parse(&["--unknown"]);

        assert!(matches!(result, Err(Error::Cli(_))));
    }

    #[test]
    fn help_is_cli_error() {
        let result = parse(&["--help"]);

        assert!(matches!(result, Err(Error::Cli(_))));
    }

    #[test]
    fn missing_key_file_is_config_error() {
        let result =
            Config::parse_from(["lwm2mserver-rs", "ppp0", "--lb-key-file", "/nonexistent"]);

        assert!(matches!(result, Err(Error::Config(_))));
    }

    #[test]
    fn key_file_without_network_key_is_config_error() {
        let key = key_file("{}");

        let result = Config::parse_from([
            "lwm2mserver-rs",
            "ppp0",
            "--lb-key-file",
            key.path.to_str().unwrap(),
        ]);

        assert!(matches!(result, Err(Error::Config(_))));
    }

    #[test]
    fn key_file_with_invalid_hex_is_config_error() {
        let key = key_file(r#"{"network_key": "0g"}"#);

        let result = Config::parse_from([
            "lwm2mserver-rs",
            "ppp0",
            "--lb-key-file",
            key.path.to_str().unwrap(),
        ]);

        assert!(matches!(result, Err(Error::Config(_))));
    }

    #[test]
    fn ipso_directories_are_empty_by_default() {
        let cfg = parse(&[]).unwrap();

        assert!(cfg.ipso_directories.is_empty());
    }

    #[test]
    fn ipso_directories_take_multiple_values() {
        let cfg = parse(&["--ipso-directories", "/a", "/b"]).unwrap();

        assert_eq!(
            cfg.ipso_directories,
            vec![PathBuf::from("/a"), PathBuf::from("/b")]
        );
    }

    #[test]
    fn state_storage_defaults_to_working_directory() {
        let cfg = parse(&[]).unwrap();

        assert_eq!(cfg.state_storage, PathBuf::from("."));
    }

    #[test]
    fn state_storage_is_set() {
        let cfg = parse(&["--state-storage", "/var/lib/lwm2m"]).unwrap();

        assert_eq!(cfg.state_storage, PathBuf::from("/var/lib/lwm2m"));
    }

    #[test]
    fn encryption_is_enabled_by_default() {
        let cfg = parse(&[]).unwrap();

        assert!(!cfg.no_encryption);
    }

    #[test]
    fn no_encryption_disables_encryption() {
        let cfg = parse(&["--no-encryption"]).unwrap();

        assert!(cfg.no_encryption);
    }
}
