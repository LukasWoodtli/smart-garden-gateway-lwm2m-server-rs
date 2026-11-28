// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

mod common;

use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::test]
async fn ipc_read_devices_returns_empty_payload() {
    let gw = common::TestGateway::start().await;

    let stream = tokio::net::UnixStream::connect(&gw.ipc_path).await.unwrap();
    let (reader, mut writer) = tokio::io::split(stream);

    writer
        .write_all(
            b"[{\"op\":\"read\",\"entity\":{\"service\":\"lwm2mserver\",\"path\":\"devices\"}}]\n",
        )
        .await
        .unwrap();

    let mut lines = BufReader::new(reader).lines();
    let line = tokio::time::timeout(Duration::from_secs(1), lines.next_line())
        .await
        .expect("timeout")
        .expect("io error")
        .expect("connection closed");

    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp[0]["success"], true);
    assert_eq!(resp[0]["payload"], serde_json::json!({}));

    gw.stop().await;
}

#[tokio::test]
async fn ipc_invalid_json_returns_error() {
    let gw = common::TestGateway::start().await;

    let stream = tokio::net::UnixStream::connect(&gw.ipc_path).await.unwrap();
    let (reader, mut writer) = tokio::io::split(stream);

    writer.write_all(b"not valid json\n").await.unwrap();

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

// ── Device read ──────────────────────────────────────────────────────────────

use coap_lite::{
    CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType as Method,
    ResponseType as Status,
};
use serde_json::json;
use tokio::net::UdpSocket;

const SGTIN: &str = "test-device";
const URN: &str = "urn:oma:lwm2m:x:32765:0.0";

/// Send one IPC request and return its response.
async fn ipc_request(gw: &common::TestGateway, request: serde_json::Value) -> serde_json::Value {
    let stream = tokio::net::UnixStream::connect(&gw.ipc_path).await.unwrap();
    let (reader, mut writer) = tokio::io::split(stream);
    let mut line = json!([request]).to_string();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();

    let mut lines = BufReader::new(reader).lines();
    let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .expect("timeout")
        .expect("io error")
        .expect("connection closed");
    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    resp[0].clone()
}

fn device_read(path: &str) -> serde_json::Value {
    json!({"op": "read", "entity": {"device": SGTIN, "path": path}})
}

fn error_message(text: &str) -> serde_json::Value {
    json!({"success": false, "payload": {"vs": text}, "metadata": {"error_source": "lwm2mserver"}})
}

/// Include and register a device with the testing object 32765 version 0.0.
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
    pkt.payload = b"</32765/0>;ver=0.0".to_vec();
    device
        .send_to(&pkt.to_bytes().unwrap(), gw.coap_addr)
        .await
        .unwrap();

    let reply = Packet::from_bytes(&recv_packet(&device).await).unwrap();
    assert_eq!(reply.header.code, MessageClass::Response(Status::Created));
    device
}

async fn recv_packet(sock: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0u8; 1500];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("response timeout")
        .unwrap();
    buf[..len].to_vec()
}

/// Answer the next request on `device` with `status` and a SenML-CBOR
/// `payload`. Returns the URI path of the request.
fn answer_next_request(
    device: UdpSocket,
    server: std::net::SocketAddr,
    status: Status,
    payload: Option<Vec<u8>>,
) -> tokio::task::JoinHandle<String> {
    tokio::spawn(async move {
        let request = Packet::from_bytes(&recv_packet(&device).await).unwrap();
        let mut ack = Packet::new();
        ack.header.set_type(MessageType::Acknowledgement);
        ack.header.code = MessageClass::Response(status);
        ack.header.message_id = request.header.message_id;
        ack.set_token(request.get_token().to_vec());
        if let Some(payload) = payload {
            ack.set_content_format(ContentFormat::ApplicationSenmlCBOR);
            ack.payload = payload;
        }
        device
            .send_to(&ack.to_bytes().unwrap(), server)
            .await
            .unwrap();
        uri_path(&request)
    })
}

fn uri_path(packet: &Packet) -> String {
    packet
        .get_option(CoapOption::UriPath)
        .map(|segments| {
            segments
                .iter()
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default()
}

/// SenML-CBOR with one string value at `name`.
fn senml_string(name: &str, value: &str) -> Vec<u8> {
    use ciborium::value::Value as Cbor;
    let record = Cbor::Map(vec![
        (Cbor::from(0), Cbor::from(name)),
        (Cbor::from(3), Cbor::from(value)),
    ]);
    let mut buf = Vec::new();
    ciborium::into_writer(&Cbor::Array(vec![record]), &mut buf).unwrap();
    buf
}

async fn device_id(gw: &common::TestGateway) -> u32 {
    let (_, id, _) = gw.registry.addr_and_id_by_endpoint(SGTIN).await.unwrap();
    id
}

#[tokio::test]
async fn ipc_read_resource_returns_payload_and_metadata() {
    let gw = common::TestGateway::start().await;
    let device = register_device(&gw).await;
    let senml = senml_string("/32765/0/1", "hello");
    let answer = answer_next_request(device, gw.coap_addr, Status::Content, Some(senml));

    let resp = ipc_request(&gw, device_read("testing/0/string_single")).await;

    assert_eq!(answer.await.unwrap(), "32765/0/1");
    assert_eq!(resp["success"], true);
    assert_eq!(
        resp["metadata"],
        json!({
            "lwm2m_client_id": device_id(&gw).await,
            "lwm2m_uri": [32765, 0, 1],
            "lwm2m_response": "CONTENT",
            "lwm2m_response_code": 69,
        })
    );
    assert_eq!(resp["payload"]["vs"], "hello");
    assert_eq!(resp["payload"]["_urn"], URN);
    assert!(resp["payload"]["ts"].is_u64());

    gw.stop().await;
}

#[tokio::test]
async fn ipc_read_publishes_overwrite_event_and_stores_state() {
    let gw = common::TestGateway::start().await;
    let device = register_device(&gw).await;
    let mut events = gw.event_sender.subscribe();
    let senml = senml_string("/32765/0/1", "hello");
    let answer = answer_next_request(device, gw.coap_addr, Status::Content, Some(senml));

    let resp = ipc_request(&gw, device_read("testing/0/string_single")).await;

    answer.await.unwrap();
    let line = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .expect("no event")
        .unwrap();
    let event: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(event[0]["op"], "overwrite");
    assert_eq!(
        event[0]["entity"],
        json!({"device": SGTIN, "path": "testing/0/string_single"})
    );
    assert_eq!(event[0]["payload"], resp["payload"]);
    assert_eq!(event[0]["metadata"]["source"], "lwm2mserver");
    let (state, _) = gw.registry.device_state_by_endpoint(SGTIN).await.unwrap();
    assert_eq!(state["testing"]["0"]["string_single"]["vs"], "hello");
    assert_eq!(state["testing"]["_urn"], URN);

    gw.stop().await;
}

#[tokio::test]
async fn ipc_read_empty_content_has_no_payload() {
    let gw = common::TestGateway::start().await;
    let device = register_device(&gw).await;
    let answer = answer_next_request(device, gw.coap_addr, Status::Content, Some(Vec::new()));

    let resp = ipc_request(&gw, device_read("32765/0/1")).await;

    answer.await.unwrap();
    assert_eq!(resp["success"], true);
    assert_eq!(resp["metadata"]["lwm2m_response_code"], 69);
    assert!(resp.get("payload").is_none(), "unexpected payload: {resp}");

    gw.stop().await;
}

#[tokio::test]
async fn ipc_read_not_found_returns_metadata() {
    let gw = common::TestGateway::start().await;
    let device = register_device(&gw).await;
    let answer = answer_next_request(device, gw.coap_addr, Status::NotFound, None);

    let resp = ipc_request(&gw, device_read("32765/0")).await;

    assert_eq!(answer.await.unwrap(), "32765/0");
    assert_eq!(
        resp,
        json!({
            "success": false,
            "metadata": {
                "lwm2m_client_id": device_id(&gw).await,
                "lwm2m_uri": [32765, 0],
                "lwm2m_response": "NOT_FOUND",
                "lwm2m_response_code": 132,
            }
        })
    );

    gw.stop().await;
}

#[tokio::test]
async fn ipc_read_unregistered_device_is_not_connected() {
    let gw = common::TestGateway::start().await;
    gw.bootstrap_registry.mark_included(SGTIN).await;

    let resp = ipc_request(&gw, device_read("testing/0/string_single")).await;

    assert_eq!(
        resp,
        error_message(&format!("Device '{SGTIN}' not connected"))
    );

    gw.stop().await;
}

#[tokio::test]
async fn ipc_read_rejects_four_segment_path() {
    let gw = common::TestGateway::start().await;

    let resp = ipc_request(&gw, device_read("32765/0/2/0")).await;

    assert_eq!(
        resp,
        error_message(
            "Read of a single instance of a multiple instance resource is not yet supported"
        )
    );

    gw.stop().await;
}

#[tokio::test]
async fn ipc_read_rejects_empty_path() {
    let gw = common::TestGateway::start().await;

    let resp = ipc_request(&gw, device_read("")).await;

    assert_eq!(resp, error_message("Must specify object to read"));

    gw.stop().await;
}

#[tokio::test]
async fn ipc_read_entity_incomplete_has_python_name() {
    let gw = common::TestGateway::start().await;
    let device = register_device(&gw).await;
    let answer = answer_next_request(device, gw.coap_addr, Status::RequestEntityIncomplete, None);

    let resp = ipc_request(&gw, device_read("32765/0/1")).await;

    answer.await.unwrap();
    assert_eq!(resp["success"], false);
    assert_eq!(resp["metadata"]["lwm2m_response"], "REQ_ENTITY_INCOMPLETE");
    assert_eq!(resp["metadata"]["lwm2m_response_code"], 136);

    gw.stop().await;
}

#[tokio::test]
async fn ipc_read_service_unavailable_is_unreachable() {
    let gw = common::TestGateway::start().await;
    let device = register_device(&gw).await;
    let answer = answer_next_request(device, gw.coap_addr, Status::ServiceUnavailable, None);

    let resp = ipc_request(&gw, device_read("32765/0/1")).await;

    answer.await.unwrap();
    assert_eq!(
        resp,
        error_message(&format!("Device '{SGTIN}' unreachable"))
    );

    gw.stop().await;
}

#[tokio::test]
async fn ipc_read_without_path_is_rejected() {
    let gw = common::TestGateway::start().await;

    let request = json!({"op": "read", "entity": {"device": SGTIN}});
    let resp = ipc_request(&gw, request).await;

    assert_eq!(resp, error_message("Must specify path in entity"));

    gw.stop().await;
}
