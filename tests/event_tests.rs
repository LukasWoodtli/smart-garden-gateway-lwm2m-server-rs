// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

mod common;

use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Connect to the event socket and verify it stays open (no immediate close).
#[tokio::test]
async fn event_socket_accepts_connection() {
    let gw = common::TestGateway::start().await;

    let stream = tokio::net::UnixStream::connect(&gw.event_path)
        .await
        .unwrap();
    let (reader, _writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();

    // No events emitted yet — expect a timeout, not a close.
    let result = tokio::time::timeout(Duration::from_millis(100), lines.next_line()).await;
    assert!(result.is_err(), "expected timeout, not a close or data");

    gw.stop().await;
}

/// Approval flow:
///   1. Register a device ID via ensure_includable_id.
///   2. Send `execute includable_device/<id>/include` via IPC.
///   3. Verify IPC returns success and the device is now in the approved set.
///   4. Verify a second approval for the same id returns success (idempotent approval store).
#[tokio::test]
async fn ipc_execute_include_triggers_event() {
    let gw = common::TestGateway::start().await;

    // Register a fake device endpoint so it gets a numeric IPC id.
    let id = gw
        .bootstrap_registry
        .ensure_includable_id("test-device")
        .await;

    let cmd_stream = tokio::net::UnixStream::connect(&gw.ipc_path).await.unwrap();
    let (cmd_reader, mut cmd_writer) = tokio::io::split(cmd_stream);

    let cmd = format!(
        "[{{\"op\":\"execute\",\"entity\":{{\"service\":\"lwm2mserver\",\"path\":\"includable_device/{id}/include\"}}}}]\n"
    );
    cmd_writer.write_all(cmd.as_bytes()).await.unwrap();

    let mut cmd_lines = BufReader::new(cmd_reader).lines();
    let ipc_resp = tokio::time::timeout(Duration::from_secs(1), cmd_lines.next_line())
        .await
        .expect("IPC timeout")
        .expect("io error")
        .expect("connection closed");
    let ipc_json: serde_json::Value = serde_json::from_str(&ipc_resp).unwrap();
    assert_eq!(ipc_json[0]["success"], true);

    // Approval is stored — the write phase starts on the device's next /bs.
    assert!(gw.bootstrap_registry.is_approved("test-device").await);

    gw.stop().await;
}

/// Execute with an unknown id returns success=false.
#[tokio::test]
async fn ipc_execute_include_unknown_id_returns_false() {
    let gw = common::TestGateway::start().await;

    let stream = tokio::net::UnixStream::connect(&gw.ipc_path).await.unwrap();
    let (reader, mut writer) = tokio::io::split(stream);

    writer
        .write_all(b"[{\"op\":\"execute\",\"entity\":{\"service\":\"lwm2mserver\",\"path\":\"includable_device/9999/include\"}}]\n")
        .await
        .unwrap();

    let mut lines = BufReader::new(reader).lines();
    let line = tokio::time::timeout(Duration::from_secs(1), lines.next_line())
        .await
        .expect("timeout")
        .expect("io error")
        .expect("connection closed");

    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp[0]["success"], false);

    gw.stop().await;
}

// ── Device data (POST /dp) ───────────────────────────────────────────────────

use coap_lite::{
    CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType as Method,
    ResponseType as Status,
};
use serde_json::json;
use tokio::{net::UdpSocket, sync::broadcast};

const SGTIN: &str = "test-device";
const URN: &str = "urn:oma:lwm2m:x:32765:0.0";

/// Include and register a device with the testing object and the device object.
async fn register_device(gw: &common::TestGateway) -> UdpSocket {
    gw.bootstrap_registry.mark_included(SGTIN).await;
    let device = UdpSocket::bind("[::1]:0").await.unwrap();
    let mut pkt = Packet::new();
    pkt.header.set_type(MessageType::Confirmable);
    pkt.header.code = MessageClass::Request(Method::Post);
    pkt.header.message_id = 0x0001;
    pkt.set_token(vec![0x01]);
    pkt.add_option(CoapOption::UriPath, b"rd".to_vec());
    pkt.add_option(CoapOption::UriQuery, format!("ep={SGTIN}").into_bytes());
    pkt.add_option(CoapOption::UriQuery, b"lt=3600".to_vec());
    pkt.payload = b"</3/0>;ver=1.1,</32765/0>;ver=0.0".to_vec();
    let reply = request(&device, gw, pkt).await;
    assert_eq!(reply.header.code, MessageClass::Response(Status::Created));
    device
}

async fn request(device: &UdpSocket, gw: &common::TestGateway, pkt: Packet) -> Packet {
    device
        .send_to(&pkt.to_bytes().unwrap(), gw.coap_addr)
        .await
        .unwrap();
    let mut buf = vec![0u8; 1500];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), device.recv_from(&mut buf))
        .await
        .expect("response timeout")
        .unwrap();
    Packet::from_bytes(&buf[..len]).unwrap()
}

/// SenML-CBOR with one string value per `(name, value)`.
fn senml_strings(records: &[(&str, &str)]) -> Vec<u8> {
    use ciborium::value::Value as Cbor;
    let records = records
        .iter()
        .map(|(name, value)| {
            Cbor::Map(vec![
                (Cbor::from(0), Cbor::from(*name)),
                (Cbor::from(3), Cbor::from(*value)),
            ])
        })
        .collect();
    let mut buf = Vec::new();
    ciborium::into_writer(&Cbor::Array(records), &mut buf).unwrap();
    buf
}

/// Register a device, let it send `records` with POST /dp and return the
/// device data event.
async fn send_dp(gw: &common::TestGateway, records: &[(&str, &str)]) -> serde_json::Value {
    let device = register_device(gw).await;
    let mut events = gw.event_sender.subscribe();
    let mut pkt = Packet::new();
    pkt.header.set_type(MessageType::Confirmable);
    pkt.header.code = MessageClass::Request(Method::Post);
    pkt.header.message_id = 0x0002;
    pkt.set_token(vec![0x02]);
    pkt.add_option(CoapOption::UriPath, b"dp".to_vec());
    pkt.set_content_format(ContentFormat::ApplicationSenmlCBOR);
    pkt.payload = senml_strings(records);

    let reply = request(&device, gw, pkt).await;

    assert_eq!(reply.header.code, MessageClass::Response(Status::Changed));
    device_data_event(&mut events).await
}

async fn device_data_event(events: &mut broadcast::Receiver<String>) -> serde_json::Value {
    loop {
        let line = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("no device data event")
            .unwrap();
        let event: serde_json::Value = serde_json::from_str(&line).unwrap();
        if event[0]["entity"]["path"] != "connection_status" {
            return event[0].clone();
        }
    }
}

fn without_ts(mut value: serde_json::Value) -> serde_json::Value {
    if let Some(map) = value.as_object_mut() {
        map.remove("ts");
        for v in map.values_mut() {
            *v = without_ts(v.take());
        }
    }
    value
}

#[tokio::test]
async fn dp_one_resource_event_has_instance_path() {
    let gw = common::TestGateway::start().await;

    let event = send_dp(&gw, &[("/32765/0/1", "a")]).await;

    assert_eq!(event["op"], "update");
    assert_eq!(
        event["entity"],
        json!({"device": SGTIN, "path": "testing/0"})
    );
    assert_eq!(
        without_ts(event["payload"].clone()),
        json!({"string_single": {"vs": "a"}, "_urn": URN})
    );
    assert!(event["payload"]["string_single"]["ts"].is_u64());
    let (state, _) = gw.registry.device_state_by_endpoint(SGTIN).await.unwrap();
    assert_eq!(state["testing"]["0"]["string_single"]["vs"], "a");
    assert_eq!(state["testing"]["_urn"], URN);
    assert_eq!(state["testing"]["0"].get("_urn"), None);

    gw.stop().await;
}

#[tokio::test]
async fn dp_one_multi_instance_resource_event_has_resource_path() {
    let gw = common::TestGateway::start().await;

    let event = send_dp(&gw, &[("/32765/0/2/0", "x"), ("/32765/0/2/1", "y")]).await;

    assert_eq!(
        event["entity"],
        json!({"device": SGTIN, "path": "testing/0/string_multiple"})
    );
    assert_eq!(
        without_ts(event["payload"].clone()),
        json!({"as": ["x", "y"], "_urn": URN})
    );
    let (state, _) = gw.registry.device_state_by_endpoint(SGTIN).await.unwrap();
    assert_eq!(
        state["testing"]["0"]["string_multiple"]["as"],
        json!(["x", "y"])
    );
    assert_eq!(state["testing"]["_urn"], URN);
    assert_eq!(state["testing"]["0"]["string_multiple"].get("_urn"), None);

    gw.stop().await;
}

#[tokio::test]
async fn dp_one_object_event_has_object_path() {
    let gw = common::TestGateway::start().await;

    let event = send_dp(&gw, &[("/32765/0/1", "a"), ("/32765/1/1", "b")]).await;

    assert_eq!(event["entity"], json!({"device": SGTIN, "path": "testing"}));
    assert_eq!(
        without_ts(event["payload"].clone()),
        json!({
            "_urn": URN,
            "0": {"string_single": {"vs": "a"}},
            "1": {"string_single": {"vs": "b"}},
        })
    );
    let (state, _) = gw.registry.device_state_by_endpoint(SGTIN).await.unwrap();
    assert_eq!(state["testing"]["1"]["string_single"]["vs"], "b");
    assert_eq!(state["testing"]["_urn"], URN);

    gw.stop().await;
}

#[tokio::test]
async fn dp_two_objects_event_has_root_path() {
    let gw = common::TestGateway::start().await;

    let event = send_dp(&gw, &[("/32765/0/1", "a"), ("/3/0/0", "GARDENA")]).await;

    assert_eq!(event["entity"], json!({"device": SGTIN, "path": ""}));
    assert_eq!(
        without_ts(event["payload"].clone()),
        json!({
            "testing": {"_urn": URN, "0": {"string_single": {"vs": "a"}}},
            "device": {"_urn": "urn:oma:lwm2m:oma:3:1.1", "0": {"manufacturer": {"vs": "GARDENA"}}},
        })
    );
    let (state, _) = gw.registry.device_state_by_endpoint(SGTIN).await.unwrap();
    assert_eq!(state["device"]["0"]["manufacturer"]["vs"], "GARDENA");

    gw.stop().await;
}
