// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! IPC read of a device path, as Python's `OperationHandler.read`.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use serde_json::{json, Value};
use tokio::sync::oneshot;
use tracing::{info, warn};

use crate::{
    ipc::{
        command::{coap_status_name, IpcCtx, NEXT_OP_ID},
        event::unix_ts,
    },
    lwm2m::{content_format::SENML_CBOR, ipso::IpsoModel, senml, server::DispatchRequest},
    model::{DeviceId, LwM2mCommand, LwM2mError, LwM2mResult, PendingOperation, ResourceValue},
};

const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The device and resolved path of one read.
struct ReadTarget<'a> {
    device: &'a str,
    path: &'a str,
    dev_id: DeviceId,
    ids: Vec<u16>,
    versions: HashMap<u32, String>,
}

/// Read `path` from the device `device` and build the IPC response.
pub async fn handle_device_read(device: &str, path: &str, ctx: &IpcCtx) -> Value {
    let registered = ctx.registry.addr_and_id_by_endpoint(device).await;
    let versions = registered
        .as_ref()
        .map(|(_, _, versions)| versions.clone())
        .unwrap_or_default();
    let ipso = ctx.ipso.read().unwrap().clone();

    let ids = match resolve_read_path(path, &ipso, &versions) {
        Ok(ids) => ids,
        Err(text) => return error_message(&text),
    };
    if let Some(text) = read_depth_error(&ids) {
        return error_message(text);
    }
    let Some((addr, dev_id, _)) = registered else {
        warn!(
            device,
            path,
            activity = "state",
            "Read failed: device not connected"
        );
        return error_message(&format!("Device '{device}' not connected"));
    };

    let result = await_read(addr, &ids, device, ctx).await;
    let target = ReadTarget {
        device,
        path,
        dev_id,
        ids,
        versions,
    };
    let response = read_response(&target, result, &ipso);
    publish_read_state(device, path, &response, ctx).await;
    response
}

/// Overwrite the device state with the payload of a successful read, persist
/// it and publish it, as Python's `publish_last_known_state_update`.
async fn publish_read_state(device: &str, path: &str, response: &Value, ctx: &IpcCtx) {
    if response["success"] != true {
        return;
    }
    let Some(payload) = response.get("payload") else {
        return;
    };
    let state = ctx
        .registry
        .overwrite_device_state(device, path, payload.clone())
        .await;
    if let Some(state) = state {
        let persistence = Arc::clone(&ctx.persistence);
        let endpoint = device.to_owned();
        let _ =
            tokio::task::spawn_blocking(move || persistence.save_device_state(&endpoint, &state))
                .await;
    }
    ctx.event_sender
        .send_overwrite(device, path, payload.clone());
}

/// Resolve an ID path (`32765/0/1`) or a name path (`testing/0/string_single`)
/// to IDs, as Python's `to_id_path`.
fn resolve_read_path(
    path: &str,
    ipso: &IpsoModel,
    versions: &HashMap<u32, String>,
) -> Result<Vec<u16>, String> {
    let mut segments: Vec<&str> = path.split('/').collect();
    if segments.first() == Some(&"") {
        segments.remove(0);
    }
    match parse_id_path(&segments) {
        Some(ids) => Ok(ids),
        None => resolve_name_path(&segments, ipso, versions),
    }
}

fn parse_id_path(segments: &[&str]) -> Option<Vec<u16>> {
    segments
        .iter()
        .map(|segment| segment.parse().ok())
        .collect()
}

fn resolve_name_path(
    segments: &[&str],
    ipso: &IpsoModel,
    versions: &HashMap<u32, String>,
) -> Result<Vec<u16>, String> {
    let obj_name = segments.first().copied().unwrap_or_default();
    let obj_id = ipso
        .object_id_by_name(obj_name)
        .ok_or_else(|| format!("Unknown object name '{obj_name}'"))?;
    let ver = versions.get(&obj_id).map(String::as_str);
    segments
        .iter()
        .enumerate()
        .map(|(level, segment)| match level {
            0 => Ok(obj_id),
            2 => ipso
                .resource_id_by_name(obj_id, segment, ver)
                .ok_or_else(|| format!("Unknown resource name '{segment}'")),
            _ => segment
                .parse()
                .map_err(|_| format!("Invalid ID '{segment}'")),
        })
        .map(|id| id.and_then(to_u16))
        .collect()
}

fn to_u16(id: u32) -> Result<u16, String> {
    u16::try_from(id).map_err(|_| format!("ID {id} is out of range"))
}

fn read_depth_error(ids: &[u16]) -> Option<&'static str> {
    match ids.len() {
        0 => Some("Must specify object to read"),
        1..=3 => None,
        _ => Some("Read of a single instance of a multiple instance resource is not yet supported"),
    }
}

/// Send the read to the device and wait for its result. A failed dispatch
/// or no result in time counts as a timeout.
async fn await_read(addr: SocketAddr, ids: &[u16], device: &str, ctx: &IpcCtx) -> LwM2mResult {
    let (response_tx, response_rx) = oneshot::channel();
    let op = PendingOperation::new(
        NEXT_OP_ID.fetch_add(1, Ordering::Relaxed),
        LwM2mCommand::Read { path: ids.to_vec() },
        response_tx,
    );
    let request = DispatchRequest {
        addr,
        ops: vec![op],
    };
    if ctx.dispatch_tx.send(request).await.is_err() {
        warn!(
            device,
            activity = "state",
            "IPC read: dispatch channel closed"
        );
        return Err(LwM2mError::Timeout);
    }
    match tokio::time::timeout(READ_TIMEOUT, response_rx).await {
        Ok(Ok(result)) => result,
        _ => {
            warn!(device, activity = "state", "IPC read: no result");
            Err(LwM2mError::Timeout)
        }
    }
}

fn read_response(target: &ReadTarget, result: LwM2mResult, ipso: &IpsoModel) -> Value {
    let status = match &result {
        Ok(value) => value.coap_status(),
        Err(e) => error_status(e),
    };
    let status = match status {
        Some((5, 3)) | None => {
            info!(
                device = target.device,
                activity = "state",
                "Read of {} failed: unreachable",
                target.path
            );
            return error_message(&format!("Device '{}' unreachable", target.device));
        }
        Some(status) => status,
    };

    let success = status == (2, 5);
    info!(
        device = target.device,
        activity = "state",
        "Read {}, success: {success}",
        target.path
    );
    let mut response = json!({"success": success, "metadata": metadata(target, status)});
    if let Ok(ResourceValue::Content {
        content_format: Some(SENML_CBOR),
        payload,
    }) = &result
    {
        if let Some(payload) = decode_payload(payload, target, ipso) {
            response["payload"] = payload;
        }
    }
    response
}

/// CoAP class/detail of a failed result; `None` for a timeout.
fn error_status(error: &LwM2mError) -> Option<(u8, u8)> {
    match error {
        LwM2mError::CoapError { class, detail } => Some((*class, *detail)),
        LwM2mError::NotFound => Some((4, 4)),
        LwM2mError::BadRequest => Some((4, 0)),
        LwM2mError::Timeout => None,
    }
}

fn metadata(target: &ReadTarget, (class, detail): (u8, u8)) -> Value {
    json!({
        "lwm2m_client_id": target.dev_id,
        "lwm2m_uri": target.ids,
        "lwm2m_response": coap_status_name(class, detail),
        "lwm2m_response_code": u16::from(class) * 32 + u16::from(detail),
    })
}

fn decode_payload(data: &[u8], target: &ReadTarget, ipso: &IpsoModel) -> Option<Value> {
    let decoded = senml::decode_senml(data, ipso, &target.versions, unix_ts())?;
    let path: Vec<u32> = target.ids.iter().map(|&id| u32::from(id)).collect();
    senml::extract_payload_at_path(decoded, &path)
}

/// Error response in Python's `error_message` format.
pub(super) fn error_message(text: &str) -> Value {
    json!({"success": false, "payload": {"vs": text}, "metadata": {"error_source": "lwm2mserver"}})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn testing_model() -> IpsoModel {
        IpsoModel::load_dirs(&[concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ipso")])
    }

    fn versions() -> HashMap<u32, String> {
        HashMap::from([(32765, "0.0".to_owned())])
    }

    #[test]
    fn resolve_name_path() {
        let ipso = testing_model();
        let resolve = |path| resolve_read_path(path, &ipso, &versions());
        assert_eq!(resolve("testing/0/string_single"), Ok(vec![32765, 0, 1]));
        assert_eq!(resolve("testing/0"), Ok(vec![32765, 0]));
        assert_eq!(resolve("testing"), Ok(vec![32765]));
    }

    #[test]
    fn resolve_id_path() {
        let ipso = testing_model();
        let resolve = |path| resolve_read_path(path, &ipso, &versions());
        assert_eq!(resolve("32765/0/1"), Ok(vec![32765, 0, 1]));
        assert_eq!(resolve("/3/0"), Ok(vec![3, 0]));
        assert_eq!(resolve("32765/0/2/1"), Ok(vec![32765, 0, 2, 1]));
        assert_eq!(resolve(""), Ok(vec![]));
    }

    #[test]
    fn resolve_unknown_name_fails() {
        let ipso = testing_model();
        let resolve = |path| resolve_read_path(path, &ipso, &HashMap::new());
        assert!(resolve("unknown/0/string_single").is_err());
        assert!(resolve("testing/0/unknown").is_err());
        assert!(resolve("testing/x/string_single").is_err());
    }
}
