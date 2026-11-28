// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};

use coap_lite::{
    CoapOption, MessageClass, MessageType, Packet, RequestType as Method, ResponseType as Status,
};
use rand_core::RngCore;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::{JoinError, JoinSet},
};
use tokio_util::sync::CancellationToken;
use tower::{steer::Steer, util::BoxService, Service, ServiceBuilder, ServiceExt};
use tower_resilience_coalesce::{CoalesceError, CoalesceLayer};
use tracing::{debug, error, info, warn};

use crate::{
    error::Result,
    ipc::event::EventSender,
    lwm2m::{
        bootstrap::{self, BootstrapRegistry},
        ipso::{IpsoModel, SharedIpso},
    },
    model::{LwM2mCommand, PendingOperation, FACTORY_RESET_PATH},
    persistence::{spawn_registry_save, PersistenceStore},
    registry::DeviceRegistry,
};

use super::{
    block::{block_handler_config, BlockLayer},
    content_format::SENML_CBOR,
    dedup_cache::DedupCacheLayer,
    retransmit::ack_timeouts,
    set_tclass, token_array, AckMap, TC_ENCRYPTED, TC_PLAIN,
};

/// Op-ID counter for server-internal operations (factory reset etc.).
/// Starts at 0x8000_0000 to stay well clear of IPC op IDs (which begin at 1).
static INTERNAL_OP_ID: AtomicU32 = AtomicU32::new(0x8000_0000);

const BS_PATH: &str = "bs";
const DP_PATH: &str = "dp";
const RD_PATH: &str = "rd";
const MAX_PACKET: usize = 1500;
/// Upper bound for packets handled at the same time. When it is reached, the
/// receive loop waits, so a burst cannot spawn an unbounded number of tasks.
const MAX_CONCURRENT_PACKETS: usize = 64;
/// Retransmissions per bootstrap request (GET /0/0 and each write step).
const BOOTSTRAP_MAX_RETRANSMIT: u32 = 4;

/// A CoAP message received from a device. The datagram is parsed once, in
/// the receive loop.
#[derive(Clone)]
pub struct InboundMessage {
    pub addr: SocketAddr,
    pub packet: Packet,
}

/// A response datagram and the traffic class it must be sent with.
#[derive(Clone)]
pub struct OutboundMessage {
    pub addr: SocketAddr,
    pub bytes: Vec<u8>,
    pub encrypted: bool,
}

/// Errors produced by the CoAP message-handling service.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ServerError {
    /// The handler failed (for example, a response could not be encoded).
    #[error("{0}")]
    Handler(String),
    #[error("Coalesced request was cancelled")]
    CoalesceLeaderCancelled,
    #[error("Coalesce failed to receive leader result")]
    CoalesceRecv,
}

impl From<CoalesceError<ServerError>> for ServerError {
    fn from(e: CoalesceError<ServerError>) -> Self {
        match e {
            CoalesceError::Service(inner) => inner,
            CoalesceError::LeaderCancelled => ServerError::CoalesceLeaderCancelled,
            CoalesceError::RecvError => ServerError::CoalesceRecv,
        }
    }
}

/// CoAP deduplication key per RFC 7252 §4.5: (source endpoint, Message ID).
type DedupKey = (SocketAddr, u16);

fn coap_dedup_key(msg: &InboundMessage) -> DedupKey {
    (msg.addr, msg.packet.header.message_id)
}

/// Work that must only start after the response reached the socket, such as
/// a downlink request to the device that just registered.
pub type FollowUp = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The result of handling one datagram: the response to send back (if any)
/// and the follow-up to start after that response is sent.
#[derive(Clone, Default)]
pub struct Reply {
    pub response: Option<OutboundMessage>,
    follow_up: Arc<std::sync::Mutex<Option<FollowUp>>>,
}

impl Reply {
    fn with_follow_up(
        response: OutboundMessage,
        follow_up: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            response: Some(response),
            follow_up: Arc::new(std::sync::Mutex::new(Some(Box::pin(follow_up)))),
        }
    }

    fn follow_up(follow_up: impl Future<Output = ()> + Send + 'static) -> Self {
        Self {
            response: None,
            follow_up: Arc::new(std::sync::Mutex::new(Some(Box::pin(follow_up)))),
        }
    }

    /// Takes the follow-up. Clones share it, so a replayed reply never starts
    /// the same work twice.
    pub fn take_follow_up(&self) -> Option<FollowUp> {
        self.follow_up.lock().unwrap().take()
    }
}

/// Follow-up that hands operations to the CoAP client.
fn dispatch(
    dispatch_tx: &mpsc::Sender<DispatchRequest>,
    request: DispatchRequest,
) -> impl Future<Output = ()> + Send + 'static {
    let dispatch_tx = dispatch_tx.clone();
    async move {
        let _ = dispatch_tx.send(request).await;
    }
}

impl From<Option<OutboundMessage>> for Reply {
    fn from(response: Option<OutboundMessage>) -> Self {
        Self {
            response,
            ..Self::default()
        }
    }
}

/// Tower service that parses an incoming datagram, runs the matching LwM2M
/// handler and returns the response to send back (if any).
#[derive(Clone)]
pub struct MessageHandler {
    ctx: ServerCtx,
}

impl MessageHandler {
    pub fn new(ctx: ServerCtx) -> Self {
        Self { ctx }
    }
}

impl Service<InboundMessage> for MessageHandler {
    type Response = Reply;
    type Error = ServerError;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, msg: InboundMessage) -> Self::Future {
        let ctx = self.ctx.clone();
        Box::pin(async move {
            let request = msg.packet.clone();
            match handle_packet(msg.packet, msg.addr, &ctx).await {
                Ok(reply) => Ok(reply),
                Err(e) => {
                    warn!(addr = %msg.addr, "Error handling CoAP packet: {e}");
                    internal_error_reply(&request, msg.addr)
                        .ok_or_else(|| ServerError::Handler(e.to_string()))
                }
            }
        })
    }
}

/// True for a request the device sends to us (CON/NON with a method code).
fn is_device_request(packet: &Packet) -> bool {
    let request_type = matches!(
        packet.header.get_type(),
        MessageType::Confirmable | MessageType::NonConfirmable
    );
    request_type && matches!(packet.header.code, MessageClass::Request(_))
}

/// A request whose handling failed is answered with 5.00, as in Wakaama, so
/// the device stops retransmitting it. ACK and RST get no reply.
fn internal_error_reply(request: &Packet, addr: SocketAddr) -> Option<Reply> {
    if !is_device_request(request) {
        return None;
    }
    let bytes = make_response_bytes(request, Status::InternalServerError, None).ok()?;
    let response = OutboundMessage {
        addr,
        bytes,
        encrypted: !is_bootstrap_request(request),
    };
    Some(Some(response).into())
}

type CoapService = BoxService<InboundMessage, Reply, ServerError>;
type CoapFuture = <CoapService as Service<InboundMessage>>::Future;

/// RFC 7252 §4.8.2 EXCHANGE_LIFETIME: how long a completed CON exchange may
/// still see retransmissions of the same Message ID.
pub(crate) const COAP_EXCHANGE_LIFETIME: Duration = Duration::from_secs(247);

/// RFC 7252 §4.5 response cache: replays the stored response for a
/// retransmitted (peer, MID) instead of re-running the handler.
fn coap_cache_layer() -> DedupCacheLayer {
    DedupCacheLayer::new(COAP_EXCHANGE_LIFETIME)
}

/// Singleflight per (peer, MID): a duplicate CON arriving while the original
/// is still being handled waits for the leader's result instead of running
/// the handler again (RFC 7252 §4.5).
fn coap_coalesce_layer() -> CoalesceLayer<DedupKey, InboundMessage, fn(&InboundMessage) -> DedupKey>
{
    CoalesceLayer::builder(coap_dedup_key as fn(&InboundMessage) -> DedupKey)
        .name("coap-coalesce")
        .build()
}

fn coap_service(ctx: ServerCtx) -> CoapService {
    coap_stack(MessageHandler::new(ctx))
}

fn coap_stack<S>(handler: S) -> CoapService
where
    S: Service<InboundMessage, Response = Reply, Error = ServerError> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    let handler = HandlerTimeout {
        inner: handler,
        limit: HANDLER_TIMEOUT,
    };
    // Dedup sits above block-wise transfer, as in Wakaama: a retransmitted
    // block gets the cached reply and never touches the reassembly state.
    let requests = ServiceBuilder::new()
        .boxed()
        .layer(coap_cache_layer())
        .map_err(ServerError::from)
        .layer(coap_coalesce_layer())
        .layer(BlockLayer::new(block_handler_config()))
        .service(handler.clone());
    let others = BoxService::new(handler);
    ServiceBuilder::new()
        .boxed()
        .concurrency_limit(MAX_CONCURRENT_PACKETS)
        .service(Steer::new(vec![requests, others], route_by_type))
}

/// Upper bound for handling one message. Handlers finish in milliseconds;
/// this only frees the concurrency slot of a handler that got stuck.
const HANDLER_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounds the handler's run time, so a stuck handler cannot hold a
/// concurrency slot (and its coalesced duplicates) forever. A timed-out
/// request is answered with 5.00.
#[derive(Clone)]
struct HandlerTimeout<S> {
    inner: S,
    limit: Duration,
}

impl<S> Service<InboundMessage> for HandlerTimeout<S>
where
    S: Service<InboundMessage, Response = Reply, Error = ServerError>,
    S::Future: Send + 'static,
{
    type Response = Reply;
    type Error = ServerError;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, msg: InboundMessage) -> Self::Future {
        let (addr, request) = (msg.addr, msg.packet.clone());
        let handling = self.inner.call(msg);
        let limit = self.limit;
        Box::pin(async move {
            match tokio::time::timeout(limit, handling).await {
                Ok(result) => result,
                Err(_) => {
                    warn!(%addr, "CoAP handler timed out");
                    internal_error_reply(&request, addr)
                        .ok_or_else(|| ServerError::Handler("handler timed out".into()))
                }
            }
        })
    }
}

const REQUEST_STACK: usize = 0;
const OTHER_STACK: usize = 1;

/// Only device requests (CON/NON) go through the dedup layers. ACK and RST
/// carry our own message IDs, which can equal the ID of a device request.
fn route_by_type(msg: &InboundMessage, _: &[CoapService]) -> usize {
    match msg.packet.header.get_type() {
        MessageType::Confirmable | MessageType::NonConfirmable => REQUEST_STACK,
        MessageType::Acknowledgement | MessageType::Reset => OTHER_STACK,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    socket: Arc<UdpSocket>,
    registry: DeviceRegistry,
    bootstrap_registry: BootstrapRegistry,
    coap_dispatch_tx: mpsc::Sender<DispatchRequest>,
    event_sender: EventSender,
    ipso: SharedIpso,
    persistence: Arc<PersistenceStore>,
    client_acks: AckMap,
    cancel: CancellationToken,
) -> Result<()> {
    let ctx = ServerCtx {
        socket,
        registry,
        bootstrap_registry,
        coap_dispatch_tx,
        event_sender,
        ipso,
        persistence,
        client_acks,
    };
    serve(ctx, cancel).await
}

async fn serve(ctx: ServerCtx, cancel: CancellationToken) -> Result<()> {
    let socket = ctx.socket.clone();
    let registry = ctx.registry.clone();
    let acks = ctx.client_acks.clone();
    let mut service = coap_service(ctx);

    let mut buf = vec![0u8; MAX_PACKET];
    // Packets are handled concurrently so a slow handler cannot stall the
    // receive loop.
    let mut tasks: JoinSet<std::result::Result<Reply, ServerError>> = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                info!("CoAP server shutting down");
                return Ok(());
            }
            accepted = accept_packet(&mut service, &socket, &registry, &mut buf) => {
                if let Some(handling) = accepted {
                    tasks.spawn(handling);
                }
            }
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                finish_packet(joined, &socket, &acks).await;
            }
        }
    }
}

/// Waits for a free handler slot, then receives the next datagram and starts
/// handling it. Datagrams that are not valid CoAP are dropped; a malformed
/// CON is rejected with RST.
async fn accept_packet(
    service: &mut CoapService,
    socket: &UdpSocket,
    registry: &DeviceRegistry,
    buf: &mut [u8],
) -> Option<CoapFuture> {
    let service = match service.ready().await {
        Ok(service) => service,
        Err(e) => {
            error!("CoAP service not ready: {e}");
            return None;
        }
    };
    match socket.recv_from(buf).await {
        Ok((len, addr)) => {
            debug!(%addr, bytes = len, "CoAP packet received");
            match Packet::from_bytes(&buf[..len]) {
                Ok(packet) => Some(service.call(InboundMessage { addr, packet })),
                Err(e) => {
                    warn!(%addr, "Dropping invalid CoAP datagram: {e:?}");
                    reject_malformed_con(socket, registry, &buf[..len], addr).await;
                    None
                }
            }
        }
        Err(e) => {
            match recv_error_backoff(e.kind()) {
                None => debug!("UDP recv error: {e}"),
                Some(backoff) => {
                    error!("UDP recv error: {e}");
                    tokio::time::sleep(backoff).await;
                }
            }
            None
        }
    }
}

/// Pause after a receive error that can repeat at once (for example a lost
/// interface), so the loop does not spin and flood the log.
const RECV_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Linux reports ICMP errors for earlier sends (port unreachable) on the
/// next receive; those need no pause.
fn recv_error_backoff(kind: std::io::ErrorKind) -> Option<Duration> {
    use std::io::ErrorKind::{ConnectionRefused, ConnectionReset};
    match kind {
        ConnectionRefused | ConnectionReset => None,
        _ => Some(RECV_ERROR_BACKOFF),
    }
}

/// A NON response is a new message (RFC 7252 §5.2.3), so it gets a Message
/// ID from our own MID space, shared with downlink requests. A cached reply
/// replayed for a retransmitted NON request gets a fresh MID as well.
fn with_own_mid_if_non(response: &OutboundMessage, acks: &AckMap) -> OutboundMessage {
    let Ok(mut packet) = Packet::from_bytes(&response.bytes) else {
        return response.clone();
    };
    if packet.header.get_type() != MessageType::NonConfirmable {
        return response.clone();
    }
    packet.header.message_id = acks.next_mid();
    match packet.to_bytes() {
        Ok(bytes) => OutboundMessage {
            bytes,
            ..response.clone()
        },
        Err(_) => response.clone(),
    }
}

/// RFC 7252 §4.2: a CON with a message format error is rejected with RST.
/// Only the 4-byte header is needed to address it.
async fn reject_malformed_con(
    socket: &UdpSocket,
    registry: &DeviceRegistry,
    datagram: &[u8],
    addr: SocketAddr,
) {
    let Some(mid) = malformed_con_mid(datagram) else {
        return;
    };
    let reset = OutboundMessage {
        addr,
        bytes: reset_bytes(mid),
        encrypted: registry.endpoint_by_addr(addr).await.is_some(),
    };
    if let Err(e) = send_response(socket, &reset).await {
        warn!(%addr, "Error sending CoAP reset: {e}");
    }
}

/// Message ID of a datagram with a CoAP version 1 CON header.
fn malformed_con_mid(datagram: &[u8]) -> Option<u16> {
    const VERSION_1_CON: u8 = 0b0100_0000;
    match datagram {
        [first, _, hi, lo, ..] if first & 0b1111_0000 == VERSION_1_CON => {
            Some(u16::from_be_bytes([*hi, *lo]))
        }
        _ => None,
    }
}

/// An empty RST message (RFC 7252 §3) for `mid`.
fn reset_bytes(mid: u16) -> Vec<u8> {
    const VERSION_1_RST: u8 = 0b0111_0000;
    let [hi, lo] = mid.to_be_bytes();
    vec![VERSION_1_RST, 0, hi, lo]
}

/// Sends the response of a handled packet, then starts its follow-up, so
/// the device sees the response first.
async fn finish_packet(
    joined: std::result::Result<std::result::Result<Reply, ServerError>, JoinError>,
    socket: &UdpSocket,
    acks: &AckMap,
) {
    let reply = match joined {
        Ok(Ok(reply)) => reply,
        Ok(Err(e)) => return warn!("Error handling CoAP packet: {e}"),
        Err(e) => return error!("CoAP handler task failed: {e}"),
    };
    if let Some(response) = &reply.response {
        let response = with_own_mid_if_non(response, acks);
        if let Err(e) = send_response(socket, &response).await {
            warn!(addr = %response.addr, "Error sending CoAP response: {e}");
        }
    }
    if let Some(follow_up) = reply.take_follow_up() {
        tokio::spawn(follow_up);
    }
}

/// A set of operations ready to be sent to a device.
pub struct DispatchRequest {
    pub addr: SocketAddr,
    pub ops: Vec<PendingOperation>,
}

/// Shared server state threaded through packet handlers.
#[derive(Clone)]
pub struct ServerCtx {
    socket: Arc<UdpSocket>,
    registry: DeviceRegistry,
    bootstrap_registry: BootstrapRegistry,
    coap_dispatch_tx: mpsc::Sender<DispatchRequest>,
    event_sender: EventSender,
    ipso: SharedIpso,
    persistence: Arc<PersistenceStore>,
    client_acks: AckMap,
}

async fn send_response(socket: &UdpSocket, response: &OutboundMessage) -> Result<()> {
    if response.encrypted {
        send_encrypted_packet(socket, &response.bytes, response.addr).await
    } else {
        send_bootstrap_packet(socket, &response.bytes, response.addr).await
    }
}

async fn handle_packet(packet: Packet, addr: SocketAddr, ctx: &ServerCtx) -> Result<Reply> {
    debug!(%addr, coap = %super::coap_summary(&packet), "CoAP rx");

    if let Some(endpoint) = ctx.registry.touch(addr).await {
        info!(device = %endpoint, activity = "connection-status", "Device is online");
        ctx.event_sender.send_connection_status(&endpoint, true);
    }

    match packet.header.get_type() {
        // Device initiating a request to the server (registration, update).
        MessageType::Confirmable | MessageType::NonConfirmable => match packet.header.code {
            MessageClass::Request(Method::Post) => {
                return handle_post(packet, addr, ctx).await;
            }
            MessageClass::Request(Method::Delete) => {
                return handle_delete(packet, addr, ctx).await.map(Reply::from);
            }
            // CoAP ping (RFC 7252 §4.3): an empty CON is answered with RST.
            MessageClass::Empty if packet.header.get_type() == MessageType::Confirmable => {
                return Ok(Some(reset_message(&packet, addr, ctx).await).into());
            }
            MessageClass::Response(_) => {
                return handle_separate_response(packet, addr, ctx).await;
            }
            MessageClass::Request(other) => {
                warn!(%addr, ?other, "Unsupported CoAP request method");
                let response = encrypted_response(addr, &packet, Status::MethodNotAllowed, None)?;
                return Ok(Some(response).into());
            }
            other => {
                warn!(%addr, ?other, "Unexpected CoAP message from device");
            }
        },
        // Device acknowledging one of our downlink requests.
        MessageType::Acknowledgement => {
            handle_ack(packet, addr, &ctx.bootstrap_registry, &ctx.client_acks).await?;
        }
        MessageType::Reset => {
            // Device rejected our message — fail the waiting exchange.
            let token = token_array(packet.get_token());
            if ctx.bootstrap_registry.is_pending(&token).await {
                warn!(%addr, "Bootstrap GET /0/0 reset by device");
            } else if ctx
                .bootstrap_registry
                .complete_write_ack(&token, false)
                .await
            {
                warn!(%addr, "Bootstrap write op reset by device");
            } else {
                // Drop the sender — the client service stack reports Reset.
                ctx.client_acks.reset(addr, packet.header.message_id).await;
            }
        }
    }
    Ok(Reply::default())
}

/// A response the device sends in its own message after an empty ACK (RFC
/// 7252 §5.2.2). A CON is acknowledged, or rejected with RST if no exchange
/// waits for it.
async fn handle_separate_response(
    packet: Packet,
    addr: SocketAddr,
    ctx: &ServerCtx,
) -> Result<Reply> {
    let confirmable = packet.header.get_type() == MessageType::Confirmable;
    let mid = packet.header.message_id;
    let delivered = ctx.client_acks.complete_response(addr, packet).await;
    if !confirmable {
        return Ok(Reply::default());
    }
    if !delivered {
        warn!(%addr, mid, "Separate response without waiting exchange");
        let mut message = Packet::new();
        message.header.message_id = mid;
        return Ok(Some(reset_message(&message, addr, ctx).await).into());
    }
    let mut ack = Packet::new();
    ack.header.set_type(MessageType::Acknowledgement);
    ack.header.code = MessageClass::Empty;
    ack.header.message_id = mid;
    let bytes = ack
        .to_bytes()
        .map_err(|e| crate::error::Error::Coap(format!("{e:?}")))?;
    Ok(Some(OutboundMessage {
        addr,
        bytes,
        encrypted: true,
    })
    .into())
}

async fn handle_post(packet: Packet, addr: SocketAddr, ctx: &ServerCtx) -> Result<Reply> {
    let path = uri_path(&packet);
    let path_parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    match path_parts.as_slice() {
        // POST /bs?ep=<name>&pct=<fmt>  — bootstrap request
        [p] if *p == BS_PATH => {
            handle_bootstrap(
                packet,
                addr,
                &ctx.socket,
                &ctx.bootstrap_registry,
                &ctx.event_sender,
                &ctx.persistence,
            )
            .await
        }
        // POST /rd?ep=<name>&lt=<lifetime>&b=U  — new registration
        [p] if *p == RD_PATH => {
            handle_registration(
                packet,
                addr,
                &ctx.registry,
                &ctx.bootstrap_registry,
                &ctx.coap_dispatch_tx,
                &ctx.persistence,
            )
            .await
        }
        // POST /rd/<id>  — registration update (heartbeat)
        [p, _id] if *p == RD_PATH => {
            handle_update(packet, addr, &ctx.registry, &ctx.coap_dispatch_tx).await
        }
        // POST /dp  — device data push (SenML+CBOR state report after registration)
        [p] if *p == DP_PATH => {
            let ipso = ctx.ipso.read().unwrap().clone();
            handle_dp(
                packet,
                addr,
                &ctx.registry,
                &ctx.event_sender,
                &ipso,
                &ctx.persistence,
            )
            .await
            .map(Reply::from)
        }
        _ => {
            warn!(%addr, path, "POST to unknown path");
            let response = encrypted_response(addr, &packet, Status::NotFound, None)?;
            Ok(Some(response).into())
        }
    }
}

async fn handle_delete(
    packet: Packet,
    addr: SocketAddr,
    ctx: &ServerCtx,
) -> Result<Option<OutboundMessage>> {
    let response = encrypted_response(addr, &packet, Status::Deleted, None)?;

    let Some(endpoint) = ctx.registry.remove_by_addr(addr).await else {
        warn!(%addr, "DELETE from unknown device, ignoring");
        return Ok(Some(response));
    };

    // A device-initiated DELETE means the device is going offline temporarily (e.g. firmware
    // update reboot). It does NOT mean exclusion: the device stays included and its persisted
    // state is preserved so it can resume normally after reconnecting.
    info!(device = %endpoint, activity = "connection-status", "Device is offline");
    info!(device = %endpoint, activity = "registration", "Device deregistered");

    spawn_registry_save(ctx.registry.clone(), Arc::clone(&ctx.persistence));

    Ok(Some(response))
}

async fn handle_bootstrap(
    packet: Packet,
    addr: SocketAddr,
    socket: &Arc<UdpSocket>,
    bootstrap_registry: &BootstrapRegistry,
    event_sender: &EventSender,
    persistence: &Arc<PersistenceStore>,
) -> Result<Reply> {
    let query = uri_query(&packet);
    let params = parse_query(&query);

    let ep_raw = params.get("ep").map(String::as_str).unwrap_or("");
    let endpoint = super::sgtin_from_ep(ep_raw).to_owned();
    if endpoint.is_empty() {
        warn!(%addr, "Bootstrap request missing ep parameter");
        let response = plain_response(addr, &packet, Status::BadRequest, None)?;
        return Ok(Some(response).into());
    }

    // Every new /bs gets an event (the dedup cache answers retransmissions)
    // — assign a stable ID first.
    let id = bootstrap_registry.ensure_includable_id(&endpoint).await;
    event_sender.send_includable(id, &endpoint, false, false);
    info!(device = %endpoint, id, %addr, activity = "inclusion", "Received device inclusion request");

    // Case 1: user has approved — ACK, consume approval, start write phase.
    // The write phase is a follow-up, so it starts after the ACK is sent.
    if bootstrap_registry.is_approved(&endpoint).await {
        bootstrap_registry.consume_approval(&endpoint).await;
        let response = plain_response(addr, &packet, Status::Changed, None)?;
        info!(device = %endpoint, activity = "inclusion", "Start inclusion");

        let Some(server_uri) = bootstrap_registry.server_uri().map(str::to_owned) else {
            warn!(device = %endpoint, activity = "inclusion", "Bootstrap: SERVER_URI not configured — skipping write phase");
            return Ok(Some(response).into());
        };

        let socket_c = socket.clone();
        let br = bootstrap_registry.clone();
        let es = event_sender.clone();
        let ep = endpoint.clone();
        let ps = Arc::clone(persistence);
        let write_phase = async move {
            es.send_includable(id, &ep, true, false);
            match bootstrap_write_phase(ep.clone(), addr, socket_c, br.clone(), server_uri).await {
                Ok(()) => {
                    es.send_connection_status(&ep, true);
                    es.send_includable(id, &ep, true, true);
                    br.remove_includable_id(&ep).await;
                    br.mark_included(&ep).await;
                    let included = br.included_list().await;
                    let ps2 = Arc::clone(&ps);
                    tokio::spawn(async move {
                        let _ =
                            tokio::task::spawn_blocking(move || ps2.save_included(&included)).await;
                    });
                    info!(device = %ep, activity = "inclusion", "Inclusion completed");
                }
                Err(e) => {
                    error!(device = %ep, activity = "inclusion", "Bootstrap write phase failed: {e}");
                    br.remove_includable_id(&ep).await;
                }
            }
        };
        return Ok(Reply::with_follow_up(response, write_phase));
    }

    // Case 2: cert not yet cached — start GET /0/0 if not already in flight.
    if !bootstrap_registry.has_cert(&endpoint).await {
        let Some((token, mid)) = bootstrap_registry.begin(endpoint.clone(), addr).await else {
            info!(device = %endpoint, activity = "inclusion", "Bootstrap: GET /0/0 already in flight");
            return Ok(Reply::default());
        };
        info!(device = %endpoint, activity = "inclusion", "Device needs authentication");

        // A follow-up, so the delay does not hold a handler slot.
        let socket = socket.clone();
        let registry = bootstrap_registry.clone();
        let read = async move {
            // Device needs 0.5–3 s after sending /bs to open its receive socket.
            let delay_ms = 500 + rand_core::OsRng.next_u32() % 2501;
            tokio::time::sleep(Duration::from_millis(delay_ms as u64)).await;
            match read_security_object(&socket, &registry, addr, token, mid).await {
                Ok(()) => {
                    info!(device = %endpoint, activity = "inclusion", "Bootstrap read security object")
                }
                Err(e) => {
                    warn!(device = %endpoint, activity = "inclusion", "Bootstrap GET /0/0 failed: {e}")
                }
            }
        };
        return Ok(Reply::follow_up(read));
    }
    // else: cert cached, awaiting user approval — event already emitted, nothing more to do.

    Ok(Reply::default())
}

/// Bootstrap traffic (POST /bs) is answered without MAC-layer encryption.
pub(super) fn is_bootstrap_request(packet: &Packet) -> bool {
    uri_path(packet).trim_start_matches('/') == BS_PATH
}

/// Sends GET /0/0 (the device's security object) in the bootstrap phase and
/// retransmits it until the device answers. The ACK handler completes the
/// session.
async fn read_security_object(
    socket: &UdpSocket,
    registry: &BootstrapRegistry,
    addr: SocketAddr,
    token: [u8; 8],
    mid: u16,
) -> Result<()> {
    let mut get = Packet::new();
    get.header.set_type(MessageType::Confirmable);
    get.header.code = MessageClass::Request(Method::Get);
    get.header.message_id = mid;
    get.set_token(token[..4].to_vec());
    get.add_option(CoapOption::UriPath, b"0".to_vec());
    get.add_option(CoapOption::UriPath, b"0".to_vec());

    let bytes = get
        .to_bytes()
        .map_err(|e| crate::error::Error::Coap(format!("{e:?}")))?;
    for ack_timeout in ack_timeouts(BOOTSTRAP_MAX_RETRANSMIT) {
        if !registry.is_pending(&token).await {
            return Ok(());
        }
        send_bootstrap_packet(socket, &bytes, addr).await?;
        tokio::time::sleep(ack_timeout).await;
    }
    Ok(())
}

fn make_response_bytes(
    request: &Packet,
    status: Status,
    payload: Option<Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut response = make_response(request, status);
    if let Some(body) = payload {
        response.payload = body;
    }
    response
        .to_bytes()
        .map_err(|e| crate::error::Error::Coap(format!("{e:?}")))
}

/// Send a bootstrap-phase CoAP packet (TC=0x0c — no MAC-layer encryption).
async fn send_bootstrap_packet(socket: &UdpSocket, bytes: &[u8], addr: SocketAddr) -> Result<()> {
    if tracing::enabled!(tracing::Level::DEBUG) {
        if let Ok(pkt) = Packet::from_bytes(bytes) {
            debug!(%addr, coap = %super::coap_summary(&pkt), "CoAP tx");
        }
    }
    set_tclass(socket, TC_PLAIN);
    socket.send_to(bytes, addr).await?;
    Ok(())
}

/// Send a post-bootstrap CoAP packet (TC=0x1c — MAC-layer encryption active).
async fn send_encrypted_packet(socket: &UdpSocket, bytes: &[u8], addr: SocketAddr) -> Result<()> {
    if tracing::enabled!(tracing::Level::DEBUG) {
        if let Ok(pkt) = Packet::from_bytes(bytes) {
            debug!(%addr, coap = %super::coap_summary(&pkt), "CoAP tx");
        }
    }
    set_tclass(socket, TC_ENCRYPTED);
    socket.send_to(bytes, addr).await?;
    Ok(())
}

/// Build an RST for `message`. A registered device is past bootstrap, so its
/// RST is encrypted.
async fn reset_message(message: &Packet, addr: SocketAddr, ctx: &ServerCtx) -> OutboundMessage {
    OutboundMessage {
        addr,
        bytes: reset_bytes(message.header.message_id),
        encrypted: ctx.registry.endpoint_by_addr(addr).await.is_some(),
    }
}

/// Build a response to `request` that is sent with MAC-layer encryption.
fn encrypted_response(
    addr: SocketAddr,
    request: &Packet,
    status: Status,
    payload: Option<Vec<u8>>,
) -> Result<OutboundMessage> {
    Ok(OutboundMessage {
        addr,
        bytes: make_response_bytes(request, status, payload)?,
        encrypted: true,
    })
}

/// Build a response to `request` that is sent unencrypted (bootstrap phase).
fn plain_response(
    addr: SocketAddr,
    request: &Packet,
    status: Status,
    payload: Option<Vec<u8>>,
) -> Result<OutboundMessage> {
    Ok(OutboundMessage {
        addr,
        bytes: make_response_bytes(request, status, payload)?,
        encrypted: false,
    })
}

async fn handle_registration(
    packet: Packet,
    addr: SocketAddr,
    registry: &DeviceRegistry,
    bootstrap_registry: &BootstrapRegistry,
    coap_dispatch_tx: &mpsc::Sender<DispatchRequest>,
    persistence: &Arc<PersistenceStore>,
) -> Result<Reply> {
    let query = uri_query(&packet);
    let params = parse_query(&query);

    let ep_raw = params.get("ep").map(String::as_str).unwrap_or("");
    let endpoint = super::sgtin_from_ep(ep_raw).to_owned();
    let lifetime: u32 = params
        .get("lt")
        .and_then(|v| v.parse().ok())
        .unwrap_or(86400);
    let lwm2m_version = params
        .get("lwm2m")
        .cloned()
        .unwrap_or_else(|| "1.0".to_owned());
    let binding_mode = params.get("b").cloned().unwrap_or_default();

    if endpoint.is_empty() {
        warn!(%addr, "Registration missing ep parameter");
        let response = encrypted_response(addr, &packet, Status::BadRequest, None)?;
        return Ok(Some(response).into());
    }

    // Parse link-format body for registered objects and their versions.
    let body = std::str::from_utf8(packet.payload.as_slice()).unwrap_or("");
    let (objects, object_versions) = parse_link_format(body);

    let id = registry
        .register(
            endpoint.clone(),
            addr,
            lifetime,
            objects,
            object_versions,
            lwm2m_version,
            binding_mode,
        )
        .await;

    // 2.01 Created with Location-Path: rd / <id>
    let mut response = make_response(&packet, Status::Created);
    response.add_option(CoapOption::LocationPath, b"rd".to_vec());
    response.add_option(CoapOption::LocationPath, id.to_string().into_bytes());
    let response = OutboundMessage {
        addr,
        bytes: response
            .to_bytes()
            .map_err(|e| crate::error::Error::Coap(format!("{e:?}")))?,
        encrypted: true,
    };

    if !bootstrap_registry.is_included(&endpoint).await {
        info!(activity = "registration", device = %endpoint, "Device registered but is not included. Sending factory reset");

        let (response_tx, _) = oneshot::channel();
        let op = PendingOperation::new(
            INTERNAL_OP_ID.fetch_add(1, Ordering::Relaxed),
            LwM2mCommand::Execute {
                path: FACTORY_RESET_PATH,
                args: None,
            },
            response_tx,
        );
        let factory_reset = DispatchRequest {
            addr,
            ops: vec![op],
        };

        let registry = registry.clone();
        let ps = Arc::clone(persistence);
        let ep = endpoint.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            registry.remove_by_addr(addr).await;
            info!(device = %ep, activity = "registration", "Device disconnected after factory reset");
            spawn_registry_save(registry, ps);
        });

        let follow_up = dispatch(coap_dispatch_tx, factory_reset);
        return Ok(Reply::with_follow_up(response, follow_up));
    }

    info!(activity = "registration", device = %endpoint, "Device registered");

    spawn_registry_save(registry.clone(), Arc::clone(persistence));

    Ok(Some(response).into())
}

async fn handle_update(
    packet: Packet,
    addr: SocketAddr,
    registry: &DeviceRegistry,
    coap_dispatch_tx: &mpsc::Sender<DispatchRequest>,
) -> Result<Reply> {
    let response = encrypted_response(addr, &packet, Status::Changed, None)?;

    // Always reset the expiry timer; apply a new lifetime if lt= was included.
    let query = uri_query(&packet);
    let new_lt = parse_query(&query)
        .get("lt")
        .and_then(|v| v.parse::<u32>().ok());
    registry.renew_registration(addr, new_lt).await;

    // Drain pending ops; they are dispatched after the 2.04 is sent.
    let ops = registry.drain_pending(addr).await;
    if ops.is_empty() {
        return Ok(Some(response).into());
    }
    info!(%addr, count = ops.len(), "Dispatching pending ops on device update");
    let follow_up = dispatch(coap_dispatch_tx, DispatchRequest { addr, ops });
    Ok(Reply::with_follow_up(response, follow_up))
}

async fn handle_ack(
    packet: Packet,
    addr: SocketAddr,
    bootstrap_registry: &BootstrapRegistry,
    client_acks: &AckMap,
) -> Result<()> {
    let token = token_array(packet.get_token());

    // Write-phase ACKs (DELETE /1, PUT /1/1, DELETE /0, PUT /0/1, POST /bs finish).
    if bootstrap_registry.complete_write_ack(&token, true).await {
        return Ok(());
    }

    // Bootstrap GET /0/0 ACK — validate cert, cache on success; write phase triggered on next /bs.
    if bootstrap_registry.is_pending(&token).await {
        if let Some(session) = bootstrap_registry
            .complete(&token, packet.payload.clone())
            .await
        {
            let payload = session.pubkey_payload.as_deref().unwrap_or(&[]);
            let valid = bootstrap::parse_device_pubkey(payload).and_then(|cert_der| {
                bootstrap::validate_device_certificate(&cert_der, &session.endpoint)
            });
            match valid {
                Ok(()) => {
                    info!(
                        device = %session.endpoint,
                        bytes = payload.len(),
                        activity = "inclusion",
                        "Device available for inclusion"
                    );
                }
                Err(e) => {
                    warn!(
                        device = %session.endpoint,
                        activity = "inclusion",
                        "Device certificate rejected: {e}"
                    );
                    bootstrap_registry
                        .remove_from_cert_cache(&session.endpoint)
                        .await;
                }
            }
        }
        return Ok(());
    }

    // Route the ACK to the client exchange awaiting it (normal ops and
    // block-write blocks alike). Spurious, duplicate or foreign ACKs find no
    // matching entry and are ignored.
    client_acks.complete_ack(addr, packet).await;
    Ok(())
}

// ── Device data push (/dp) ───────────────────────────────────────────────────

async fn handle_dp(
    packet: Packet,
    addr: SocketAddr,
    registry: &DeviceRegistry,
    event_sender: &EventSender,
    ipso: &IpsoModel,
    persistence: &Arc<PersistenceStore>,
) -> Result<Option<OutboundMessage>> {
    let response = encrypted_response(addr, &packet, Status::Changed, None)?;

    if packet.payload.is_empty() {
        return Ok(Some(response));
    }

    let Some(endpoint) = registry.endpoint_by_addr(addr).await else {
        warn!(%addr, "Unknown device, ignoring /dp payload");
        return Ok(Some(response));
    };

    let obj_versions = registry
        .object_versions_by_addr(addr)
        .await
        .unwrap_or_default();

    match build_device_payload(&packet.payload, ipso, &obj_versions) {
        Some(payload) => {
            if let Some(objs) = payload.as_object() {
                let instances: Vec<String> = objs
                    .iter()
                    .flat_map(|(obj, insts)| {
                        insts
                            .as_object()
                            .map(|m| {
                                m.keys()
                                    .filter(|k| *k != "_urn")
                                    .map(|inst| format!("{obj}/{inst}"))
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default()
                    })
                    .collect();
                info!(device = %endpoint, activity = "state", "Reported object instance(s): {}", instances.join(", "));
                for (obj, insts) in objs {
                    if let Some(inst_map) = insts.as_object() {
                        for (inst, resources) in inst_map {
                            if inst == "_urn" {
                                continue;
                            }
                            if let Some(res_map) = resources.as_object() {
                                for (res, val) in res_map {
                                    if res == "_urn" {
                                        continue;
                                    }
                                    let formatted = format_resource_value(val);
                                    info!(device = %endpoint, activity = "state", "Reported resource {obj}/{inst}/{res} as {formatted}");
                                }
                            }
                        }
                    }
                }
            }
            let state = registry
                .merge_device_state_by_addr(addr, payload.clone())
                .await;
            event_sender.send_device_data(&endpoint, payload);
            let ps = Arc::clone(persistence);
            let ep = endpoint.clone();
            tokio::spawn(async move {
                let _ =
                    tokio::task::spawn_blocking(move || ps.save_device_state(&ep, &state)).await;
            });
        }
        None => {
            warn!(%addr, device = %endpoint, activity = "state", "No known objects in /dp payload")
        }
    }

    Ok(Some(response))
}

// ── SenML+CBOR → event payload ────────────────────────────────────────────────

type RawPayload = std::collections::BTreeMap<
    u32,
    std::collections::BTreeMap<u32, std::collections::BTreeMap<u32, (Vec<SenmlValue>, bool)>>,
>;

enum SenmlValue {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
    Bytes(Vec<u8>),
}

/// Parse a SenML+CBOR payload and build the event `payload` object grouped by
/// IPSO object name → instance id → resource name.  Returns `None` if the
/// payload decodes but contains no objects known to the IPSO model.
fn build_device_payload(
    data: &[u8],
    ipso: &IpsoModel,
    obj_versions: &std::collections::HashMap<u32, String>,
) -> Option<serde_json::Value> {
    use ciborium::value::Value as Cbor;

    let top: Cbor = match ciborium::from_reader(data) {
        Ok(v) => v,
        Err(e) => {
            warn!(bytes = data.len(), "CBOR decode failed: {e}");
            return None;
        }
    };

    let Cbor::Array(records) = top else {
        warn!("Expected CBOR array at top level");
        return None;
    };

    let ts = crate::ipc::event::unix_ts();
    let mut base_name = String::new();

    // obj_id → inst_id → res_id → (values, is_array)
    // is_array = true when the SenML path included a resource-instance segment OR
    // when the IPSO definition marks the resource as MultipleInstances.
    let mut raw: RawPayload = RawPayload::new();

    for record in &records {
        let Cbor::Map(fields) = record else { continue };

        let mut rel_name = String::new();
        let mut value: Option<SenmlValue> = None;

        for (key, val) in fields {
            let Cbor::Integer(i) = key else { continue };
            match i128::from(*i) {
                -2 => {
                    if let Cbor::Text(s) = val {
                        base_name = s.clone();
                    }
                }
                0 => {
                    if let Cbor::Text(s) = val {
                        rel_name = s.clone();
                    }
                }
                2 => match val {
                    Cbor::Integer(i) => {
                        value = Some(SenmlValue::Int(i128::from(*i) as i64));
                    }
                    Cbor::Float(f) => {
                        value = Some(SenmlValue::Float(*f));
                    }
                    _ => {}
                },
                3 => {
                    if let Cbor::Text(s) = val {
                        value = Some(SenmlValue::Str(s.clone()));
                    }
                }
                4 => {
                    if let Cbor::Bool(b) = val {
                        value = Some(SenmlValue::Bool(*b));
                    }
                }
                8 => {
                    if let Cbor::Bytes(b) = val {
                        value = Some(SenmlValue::Bytes(b.clone()));
                    }
                }
                _ => {}
            }
        }

        let full_path = format!("{base_name}{rel_name}");
        let Some(v) = value else { continue };
        let Some((obj_id, inst_id, res_id, has_res_inst)) = parse_lwm2m_path(&full_path) else {
            continue;
        };

        let entry = raw
            .entry(obj_id)
            .or_default()
            .entry(inst_id)
            .or_default()
            .entry(res_id)
            .or_insert_with(|| (Vec::new(), false));
        entry.0.push(v);
        entry.1 |= has_res_inst;
    }

    let mut payload = serde_json::Map::new();

    for (obj_id, instances) in &raw {
        let ver = obj_versions.get(obj_id).map(String::as_str);
        let Some(obj_def) = ipso.get_versioned(*obj_id, ver) else {
            continue;
        };

        let mut obj_json = serde_json::Map::new();
        obj_json.insert(
            "_urn".into(),
            serde_json::Value::String(obj_def.urn.clone()),
        );

        for (inst_id, resources) in instances {
            let mut inst_json = serde_json::Map::new();

            for (res_id, (values, path_is_array)) in resources {
                let (res_name, res_type, def_is_array) = match obj_def.resources.get(res_id) {
                    Some(r) => (r.name.clone(), &r.resource_type, r.multiple_instances),
                    None => (
                        res_id.to_string(),
                        &crate::lwm2m::ipso::ResourceType::Integer,
                        false,
                    ),
                };

                // Use array encoding when the IPSO def or the SenML path signals multi-instance.
                let is_array = *path_is_array || def_is_array;
                let value_json = if !is_array && values.len() == 1 {
                    encode_single_value(&values[0], res_type, ts)
                } else {
                    encode_array_value(values, res_type, ts)
                };

                inst_json.insert(res_name, value_json);
            }

            obj_json.insert(inst_id.to_string(), serde_json::Value::Object(inst_json));
        }

        payload.insert(obj_def.name.clone(), serde_json::Value::Object(obj_json));
    }

    if payload.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(payload))
    }
}

/// Parse `/<obj>/<inst>/<res>[/<res_inst>]`.
///
/// Returns `(obj_id, inst_id, res_id, has_res_inst)` where `has_res_inst` is
/// `true` when a fourth segment (resource-instance ID) is present — indicating
/// that the resource is multi-instance and its value should be wrapped in an array.
fn parse_lwm2m_path(path: &str) -> Option<(u32, u32, u32, bool)> {
    let trimmed = path.trim_start_matches('/');
    let mut parts = trimmed.splitn(5, '/');
    let obj: u32 = parts.next()?.parse().ok()?;
    let inst: u32 = parts.next()?.parse().ok()?;
    let res: u32 = parts.next()?.parse().ok()?;
    let has_res_inst = parts.next().is_some_and(|p| p.parse::<u32>().is_ok());
    Some((obj, inst, res, has_res_inst))
}

fn encode_single_value(
    v: &SenmlValue,
    res_type: &crate::lwm2m::ipso::ResourceType,
    ts: u64,
) -> serde_json::Value {
    use crate::lwm2m::ipso::ResourceType::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    match (v, res_type) {
        (SenmlValue::Int(i), Time) => serde_json::json!({"vt": *i, "ts": ts}),
        (SenmlValue::Int(i), _) => serde_json::json!({"vi": *i, "ts": ts}),
        (SenmlValue::Float(f), _) => serde_json::json!({"vf": *f, "ts": ts}),
        (SenmlValue::Str(s), _) => serde_json::json!({"vs": s,  "ts": ts}),
        (SenmlValue::Bool(b), _) => serde_json::json!({"vb": *b, "ts": ts}),
        (SenmlValue::Bytes(b), _) => serde_json::json!({"vo": STANDARD.encode(b), "ts": ts}),
    }
}

fn encode_array_value(
    values: &[SenmlValue],
    res_type: &crate::lwm2m::ipso::ResourceType,
    ts: u64,
) -> serde_json::Value {
    use crate::lwm2m::ipso::ResourceType::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    match res_type {
        String => {
            let arr: Vec<_> = values
                .iter()
                .filter_map(|v| {
                    if let SenmlValue::Str(s) = v {
                        Some(s.as_str())
                    } else {
                        None
                    }
                })
                .map(serde_json::Value::from)
                .collect();
            serde_json::json!({"as": arr, "ts": ts})
        }
        Boolean => {
            let arr: Vec<_> = values
                .iter()
                .filter_map(|v| {
                    if let SenmlValue::Bool(b) = v {
                        Some(*b)
                    } else {
                        None
                    }
                })
                .map(serde_json::Value::from)
                .collect();
            serde_json::json!({"ab": arr, "ts": ts})
        }
        Opaque => {
            let arr: Vec<_> = values
                .iter()
                .filter_map(|v| {
                    if let SenmlValue::Bytes(b) = v {
                        Some(STANDARD.encode(b))
                    } else {
                        None
                    }
                })
                .map(serde_json::Value::from)
                .collect();
            serde_json::json!({"ao": arr, "ts": ts})
        }
        // Integer, Float, Time, UnsignedInteger, CoreLink → ai / af
        _ => {
            if values.iter().all(|v| matches!(v, SenmlValue::Int(_))) {
                let arr: Vec<i64> = values
                    .iter()
                    .filter_map(|v| {
                        if let SenmlValue::Int(i) = v {
                            Some(*i)
                        } else {
                            None
                        }
                    })
                    .collect();
                serde_json::json!({"ai": arr, "ts": ts})
            } else {
                let arr: Vec<f64> = values
                    .iter()
                    .filter_map(|v| match v {
                        SenmlValue::Int(i) => Some(*i as f64),
                        SenmlValue::Float(f) => Some(*f),
                        _ => None,
                    })
                    .collect();
                serde_json::json!({"af": arr, "ts": ts})
            }
        }
    }
}

// ── Bootstrap write phase ─────────────────────────────────────────────────────

/// Execute the full bootstrap write sequence after ACKing the second POST /bs:
///   CON DELETE /1  → CON PUT /1/1  → CON DELETE /0  → CON PUT /0/1  → CON POST /bs
/// All packets are sent with TC=0x0c (no MAC-layer encryption).
async fn bootstrap_write_phase(
    endpoint: String,
    addr: SocketAddr,
    socket: Arc<UdpSocket>,
    registry: BootstrapRegistry,
    server_uri: String,
) -> Result<()> {
    info!(device = %endpoint, activity = "inclusion", "Bootstrap start");

    let server_pubkey = registry.server_pubkey_bytes().to_vec();
    let network_key = registry.network_key().to_vec();
    let server_secret = registry.server_secret_key();

    // Step 1 — DELETE /1 (clear existing Server Object instances)
    {
        info!(device = %endpoint, activity = "inclusion", "Bootstrap delete server object");
        let (token, mid) = registry.alloc_token_mid().await;
        let pkt = build_delete(mid, &token[..4], &["1"])?;
        send_con_write_step(&socket, &pkt, addr, token, &registry).await?;
        info!(device = %endpoint, activity = "inclusion", "Bootstrap server object deleted");
    }

    // Step 2 — PUT /1/1 (LWM2M Server Object: lifetime, binding, server ID)
    {
        info!(device = %endpoint, activity = "inclusion", "Bootstrap write server object");
        let (token, mid) = registry.alloc_token_mid().await;
        let payload = bootstrap::encode_server_object();
        let pkt = build_put(mid, &token[..4], &["1", "1"], SENML_CBOR, payload)?;
        send_con_write_step(&socket, &pkt, addr, token, &registry).await?;
        info!(device = %endpoint, activity = "inclusion", "Bootstrap write server object done");
    }

    // Step 3 — DELETE /0 (clear existing Security Object instances)
    {
        info!(device = %endpoint, activity = "inclusion", "Bootstrap delete security object");
        let (token, mid) = registry.alloc_token_mid().await;
        let pkt = build_delete(mid, &token[..4], &["0"])?;
        send_con_write_step(&socket, &pkt, addr, token, &registry).await?;
        info!(device = %endpoint, activity = "inclusion", "Bootstrap security object deleted");
    }

    // Step 4 — PUT /0/1 (LWM2M Security Object: URI, server pubkey, encrypted network key)
    {
        info!(device = %endpoint, activity = "inclusion", "Bootstrap write security object");
        let device_pubkey_payload = registry
            .get_cert(&endpoint)
            .await
            .ok_or_else(|| crate::error::Error::Bootstrap("device pubkey not in cache".into()))?;
        let device_pubkey_bytes = bootstrap::parse_device_pubkey(&device_pubkey_payload)?;
        let encrypted_key =
            bootstrap::encrypt_network_key(&server_secret, &device_pubkey_bytes, &network_key)?;

        let (token, mid) = registry.alloc_token_mid().await;
        let payload =
            bootstrap::encode_security_object(&server_uri, &server_pubkey, &encrypted_key);
        let pkt = build_put(mid, &token[..4], &["0", "1"], SENML_CBOR, payload)?;
        send_con_write_step(&socket, &pkt, addr, token, &registry).await?;
        info!(device = %endpoint, activity = "inclusion", "Bootstrap write security object done");
    }

    // Step 5 — POST /bs (bootstrap finish signal; device switches to encrypted traffic)
    {
        let (token, mid) = registry.alloc_token_mid().await;
        let pkt = build_post_bs(mid, &token[..4])?;
        send_con_write_step(&socket, &pkt, addr, token, &registry).await?;
    }

    Ok(())
}

/// Send a CON request and wait for the ACK, retransmitting up to
/// BOOTSTRAP_MAX_RETRANSMIT times.
async fn send_con_write_step(
    socket: &UdpSocket,
    bytes: &[u8],
    addr: SocketAddr,
    token: [u8; 8],
    registry: &BootstrapRegistry,
) -> Result<()> {
    let mut rx = registry.register_write_ack(token).await;
    for (attempt, ack_timeout) in ack_timeouts(BOOTSTRAP_MAX_RETRANSMIT).enumerate() {
        if attempt > 0 {
            tracing::debug!(attempt, %addr, "Bootstrap write: retransmitting");
        }
        send_bootstrap_packet(socket, bytes, addr).await?;

        tokio::select! {
            biased;
            result = &mut rx => {
                return match result {
                    Ok(true) => Ok(()),
                    _ => Err(crate::error::Error::Coap("bootstrap write op rejected (RST)".into())),
                };
            }
            _ = tokio::time::sleep(ack_timeout) => {}
        }
    }

    registry.cancel_write_ack(&token).await;
    Err(crate::error::Error::Coap(
        "bootstrap write: max retransmits exceeded".into(),
    ))
}

fn build_delete(mid: u16, token: &[u8], path: &[&str]) -> Result<Vec<u8>> {
    let mut pkt = Packet::new();
    pkt.header.set_type(MessageType::Confirmable);
    pkt.header.code = MessageClass::Request(Method::Delete);
    pkt.header.message_id = mid;
    pkt.set_token(token.to_vec());
    for part in path {
        pkt.add_option(CoapOption::UriPath, part.as_bytes().to_vec());
    }
    pkt.to_bytes()
        .map_err(|e| crate::error::Error::Coap(format!("{e:?}")))
}

fn build_put(mid: u16, token: &[u8], path: &[&str], cf: u16, payload: Vec<u8>) -> Result<Vec<u8>> {
    let mut pkt = Packet::new();
    pkt.header.set_type(MessageType::Confirmable);
    pkt.header.code = MessageClass::Request(Method::Put);
    pkt.header.message_id = mid;
    pkt.set_token(token.to_vec());
    for part in path {
        pkt.add_option(CoapOption::UriPath, part.as_bytes().to_vec());
    }
    pkt.add_option(CoapOption::ContentFormat, super::encode_content_format(cf));
    pkt.payload = payload;
    pkt.to_bytes()
        .map_err(|e| crate::error::Error::Coap(format!("{e:?}")))
}

fn build_post_bs(mid: u16, token: &[u8]) -> Result<Vec<u8>> {
    let mut pkt = Packet::new();
    pkt.header.set_type(MessageType::Confirmable);
    pkt.header.code = MessageClass::Request(Method::Post);
    pkt.header.message_id = mid;
    pkt.set_token(token.to_vec());
    pkt.add_option(CoapOption::UriPath, b"bs".to_vec());
    pkt.to_bytes()
        .map_err(|e| crate::error::Error::Coap(format!("{e:?}")))
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// A piggybacked ACK for a CON request; a NON request gets a NON response,
/// which gets its own Message ID when it is sent.
fn make_response(request: &Packet, status: Status) -> Packet {
    let mut response = Packet::new();
    let response_type = match request.header.get_type() {
        MessageType::NonConfirmable => MessageType::NonConfirmable,
        _ => MessageType::Acknowledgement,
    };
    response.header.set_type(response_type);
    response.header.code = MessageClass::Response(status);
    response.header.message_id = request.header.message_id;
    response.set_token(request.get_token().to_vec());
    response
}

fn uri_path(packet: &Packet) -> String {
    packet
        .get_option(CoapOption::UriPath)
        .map(|opts: &std::collections::LinkedList<Vec<u8>>| {
            opts.iter()
                .map(|v| String::from_utf8_lossy(v).into_owned())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default()
}

fn uri_query(packet: &Packet) -> String {
    packet
        .get_option(CoapOption::UriQuery)
        .map(|opts: &std::collections::LinkedList<Vec<u8>>| {
            opts.iter()
                .map(|v| String::from_utf8_lossy(v).into_owned())
                .collect::<Vec<_>>()
                .join("&")
        })
        .unwrap_or_default()
}

fn parse_query(query: &str) -> std::collections::HashMap<String, String> {
    query
        .split('&')
        .filter_map(|kv| {
            let mut parts = kv.splitn(2, '=');
            Some((
                parts.next()?.to_owned(),
                parts.next().unwrap_or("").to_owned(),
            ))
        })
        .collect()
}

/// Parse LWM2M link-format into object paths and per-object version strings.
///
/// Input: `"</3/0>;ver=1.1,</4/0>;ver=1.2,</5/0>"`
/// Returns: `(["3/0", "4/0", "5/0"], {3 → "1.1", 4 → "1.2"})`
fn parse_link_format(body: &str) -> (Vec<String>, std::collections::HashMap<u32, String>) {
    let mut objects = Vec::new();
    let mut versions = std::collections::HashMap::new();

    for link in body.split(',') {
        let link = link.trim();
        let Some(angle_end) = link.find('>') else {
            continue;
        };
        // Strip leading '<' and trailing '>'
        let path = link[1..angle_end].trim_start_matches('/').to_owned();

        // Parse semicolon-separated attributes after '>'
        let attrs = &link[angle_end + 1..];
        let ver = attrs
            .split(';')
            .filter_map(|attr| attr.strip_prefix("ver="))
            .next()
            .unwrap_or("");

        if let Some(obj_id_str) = path.split('/').next() {
            if let Ok(obj_id) = obj_id_str.parse::<u32>() {
                if !ver.is_empty() {
                    versions.insert(obj_id, ver.to_owned());
                }
            }
        }

        objects.push(path);
    }

    (objects, versions)
}

fn format_resource_value(val: &serde_json::Value) -> String {
    if let Some(v) = val.get("vs").and_then(|v| v.as_str()) {
        return format!("'{v}'");
    }
    if let Some(v) = val.get("vi") {
        return v.to_string();
    }
    if let Some(v) = val.get("vf") {
        return v.to_string();
    }
    if let Some(v) = val.get("vb") {
        return v.to_string();
    }
    if let Some(v) = val.get("vt") {
        return v.to_string();
    }
    if let Some(v) = val.get("vo").and_then(|v| v.as_str()) {
        return format!("'{v}'");
    }
    for key in ["ai", "ab", "as", "af", "ao"] {
        if let Some(v) = val.get(key) {
            return v.to_string();
        }
    }
    val.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lwm2m::ipso::IpsoModel;
    use std::sync::RwLock;

    pub(crate) fn registration_packet(mid: u16) -> Packet {
        let mut pkt = Packet::new();
        pkt.header.set_type(MessageType::Confirmable);
        pkt.header.code = MessageClass::Request(Method::Post);
        pkt.header.message_id = mid;
        pkt.set_token(vec![0x01]);
        pkt.add_option(CoapOption::UriPath, b"rd".to_vec());
        pkt.add_option(CoapOption::UriQuery, b"ep=test-device".to_vec());
        pkt.add_option(CoapOption::UriQuery, b"lt=3600".to_vec());
        pkt.add_option(CoapOption::UriQuery, b"b=U".to_vec());
        pkt
    }

    pub(crate) async fn test_ctx() -> (
        ServerCtx,
        tempfile::TempDir,
        mpsc::Receiver<DispatchRequest>,
    ) {
        let tmp = tempfile::TempDir::new().unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (dispatch_tx, dispatch_rx) = mpsc::channel(8);
        let ctx = ServerCtx {
            socket,
            registry: DeviceRegistry::new(),
            bootstrap_registry: BootstrapRegistry::new(vec![0u8; 16], Some("coap://[::1]".into())),
            coap_dispatch_tx: dispatch_tx,
            event_sender: EventSender::new(),
            ipso: Arc::new(RwLock::new(Arc::new(IpsoModel::default()))),
            persistence: Arc::new(PersistenceStore::new(
                tmp.path().join("persist"),
                "coap://[::1]",
            )),
            client_acks: crate::lwm2m::new_ack_map(),
        };
        (ctx, tmp, dispatch_rx)
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:5683".parse().unwrap()
    }

    #[tokio::test]
    async fn registration_returns_created_with_location_path() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        ctx.bootstrap_registry.mark_included("test-device").await;
        let mut service = MessageHandler::new(ctx);

        let response = service
            .call(InboundMessage {
                addr: peer(),
                packet: registration_packet(0x0001),
            })
            .await
            .unwrap()
            .response
            .expect("registration must produce a response");

        assert!(response.encrypted);
        assert_eq!(response.addr, peer());
        let pkt = Packet::from_bytes(&response.bytes).unwrap();
        assert_eq!(pkt.header.get_type(), MessageType::Acknowledgement);
        assert_eq!(pkt.header.code, MessageClass::Response(Status::Created));

        let location: Vec<String> = pkt
            .get_option(CoapOption::LocationPath)
            .map(|list| {
                list.iter()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(location.first().map(String::as_str), Some("rd"));
        assert!(location.get(1).is_some());
    }

    #[tokio::test]
    async fn post_to_unknown_path_returns_not_found() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut service = MessageHandler::new(ctx);

        let mut pkt = Packet::new();
        pkt.header.set_type(MessageType::Confirmable);
        pkt.header.code = MessageClass::Request(Method::Post);
        pkt.header.message_id = 0x0002;
        pkt.add_option(CoapOption::UriPath, b"nope".to_vec());

        let response = service
            .call(InboundMessage {
                addr: peer(),
                packet: pkt,
            })
            .await
            .unwrap()
            .response
            .expect("unknown path must produce a response");

        let pkt = Packet::from_bytes(&response.bytes).unwrap();
        assert_eq!(pkt.header.code, MessageClass::Response(Status::NotFound));
    }

    #[tokio::test]
    async fn serve_drops_unparsable_datagram_and_keeps_running() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        ctx.bootstrap_registry.mark_included("test-device").await;
        let server_addr = ctx.socket.local_addr().unwrap();
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cancel = CancellationToken::new();
        tokio::spawn(serve(ctx, cancel.clone()));

        device
            .send_to(&[0xFF, 0xFE, 0xFD], server_addr)
            .await
            .unwrap();
        device
            .send_to(
                &registration_packet(0x0003).to_bytes().unwrap(),
                server_addr,
            )
            .await
            .unwrap();

        let mut buf = [0u8; MAX_PACKET];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), device.recv_from(&mut buf))
            .await
            .expect("valid packet after garbage must still be answered")
            .unwrap();
        let pkt = Packet::from_bytes(&buf[..len]).unwrap();
        assert_eq!(pkt.header.code, MessageClass::Response(Status::Created));
        cancel.cancel();
    }

    #[tokio::test]
    async fn serve_rejects_malformed_con_with_reset() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let server_addr = ctx.socket.local_addr().unwrap();
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cancel = CancellationToken::new();
        tokio::spawn(serve(ctx, cancel.clone()));

        // CON header (MID 0x0050) with the reserved token length 9: a
        // message format error (RFC 7252 §3).
        let malformed = [0x49, 0x02, 0x00, 0x50, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        device.send_to(&malformed, server_addr).await.unwrap();

        let mut buf = [0u8; MAX_PACKET];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), device.recv_from(&mut buf))
            .await
            .expect("malformed CON must be rejected")
            .unwrap();
        let rst = Packet::from_bytes(&buf[..len]).unwrap();
        assert_eq!(rst.header.get_type(), MessageType::Reset);
        assert_eq!(rst.header.message_id, 0x0050);
        cancel.cancel();
    }

    #[test]
    fn only_persistent_recv_errors_back_off() {
        use std::io::ErrorKind;
        // ICMP errors for earlier sends are reported on the next receive.
        assert_eq!(recv_error_backoff(ErrorKind::ConnectionRefused), None);
        assert_eq!(recv_error_backoff(ErrorKind::ConnectionReset), None);
        assert_eq!(
            recv_error_backoff(ErrorKind::Other),
            Some(RECV_ERROR_BACKOFF)
        );
    }

    #[tokio::test]
    async fn non_request_gets_non_response_with_own_message_id() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        ctx.bootstrap_registry.mark_included("test-device").await;
        let server_addr = ctx.socket.local_addr().unwrap();
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cancel = CancellationToken::new();
        tokio::spawn(serve(ctx, cancel.clone()));

        let mut request = registration_packet(0x0070);
        request.header.set_type(MessageType::NonConfirmable);
        device
            .send_to(&request.to_bytes().unwrap(), server_addr)
            .await
            .unwrap();

        let mut buf = [0u8; MAX_PACKET];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), device.recv_from(&mut buf))
            .await
            .expect("NON request must be answered")
            .unwrap();
        let response = Packet::from_bytes(&buf[..len]).unwrap();
        assert_eq!(response.header.get_type(), MessageType::NonConfirmable);
        assert_eq!(
            response.header.code,
            MessageClass::Response(Status::Created)
        );
        // A NON response is a new message from our MID space (RFC 7252 §5.2.3).
        assert_ne!(response.header.message_id, 0x0070);
        cancel.cancel();
    }

    #[tokio::test]
    async fn spurious_ack_produces_no_response() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut service = MessageHandler::new(ctx);

        let mut pkt = Packet::new();
        pkt.header.set_type(MessageType::Acknowledgement);
        pkt.header.code = MessageClass::Response(Status::Changed);
        pkt.header.message_id = 0x0003;
        pkt.set_token(vec![0xAA, 0xBB]);

        let response = service
            .call(InboundMessage {
                addr: peer(),
                packet: pkt,
            })
            .await
            .unwrap();

        assert!(response.response.is_none());
    }

    #[tokio::test]
    async fn factory_reset_is_dispatched_only_after_registration_reply() {
        let (ctx, _tmp, mut dispatch_rx) = test_ctx().await;
        let mut service = MessageHandler::new(ctx);

        let reply = service
            .call(InboundMessage {
                addr: peer(),
                packet: registration_packet(0x0004),
            })
            .await
            .unwrap();

        assert!(reply.response.is_some());
        assert!(
            dispatch_rx.try_recv().is_err(),
            "factory reset must not reach the device before the 2.01"
        );
        let follow_up = reply.take_follow_up().expect("factory reset follows reply");
        follow_up.await;
        assert_eq!(dispatch_rx.try_recv().unwrap().ops.len(), 1);
    }

    #[tokio::test]
    async fn cloned_reply_dispatches_only_once() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut service = MessageHandler::new(ctx);

        let reply = service
            .call(InboundMessage {
                addr: peer(),
                packet: registration_packet(0x0005),
            })
            .await
            .unwrap();
        let replayed = reply.clone();

        assert!(reply.take_follow_up().is_some());
        assert!(replayed.take_follow_up().is_none());
    }

    #[tokio::test]
    async fn serve_sends_reply_before_dispatching_follow_up() {
        let (mut ctx, _tmp, _rx) = test_ctx().await;
        // A full dispatch channel blocks the follow-up, so the 2.01 only
        // arrives if it is sent first.
        let (dispatch_tx, mut dispatch_rx) = mpsc::channel(1);
        dispatch_tx
            .try_send(DispatchRequest {
                addr: peer(),
                ops: Vec::new(),
            })
            .unwrap();
        ctx.coap_dispatch_tx = dispatch_tx;
        let server_addr = ctx.socket.local_addr().unwrap();
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cancel = CancellationToken::new();
        tokio::spawn(serve(ctx, cancel.clone()));

        device
            .send_to(
                &registration_packet(0x0006).to_bytes().unwrap(),
                server_addr,
            )
            .await
            .unwrap();
        let mut buf = [0u8; MAX_PACKET];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), device.recv_from(&mut buf))
            .await
            .expect("2.01 must not wait for the factory reset dispatch")
            .unwrap();
        let pkt = Packet::from_bytes(&buf[..len]).unwrap();
        assert_eq!(pkt.header.code, MessageClass::Response(Status::Created));

        dispatch_rx.recv().await.unwrap();
        let factory_reset = dispatch_rx.recv().await.unwrap();
        assert_eq!(factory_reset.ops.len(), 1);
        cancel.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn service_limits_concurrent_packets() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut service = coap_service(ctx);

        let mut in_flight = Vec::new();
        for mid in 0..MAX_CONCURRENT_PACKETS as u16 {
            let svc = service.ready().await.unwrap();
            in_flight.push(svc.call(InboundMessage {
                addr: peer(),
                packet: registration_packet(mid),
            }));
        }

        let next = tokio::time::timeout(Duration::from_millis(10), service.ready()).await;
        assert!(
            next.is_err(),
            "limit must hold back packet {MAX_CONCURRENT_PACKETS}"
        );
        drop(in_flight);
        assert!(service.ready().await.is_ok());
    }

    fn bootstrap_packet(endpoint: &str, mid: u16) -> Packet {
        let mut pkt = Packet::new();
        pkt.header.set_type(MessageType::Confirmable);
        pkt.header.code = MessageClass::Request(Method::Post);
        pkt.header.message_id = mid;
        pkt.add_option(CoapOption::UriPath, b"bs".to_vec());
        pkt.add_option(CoapOption::UriQuery, format!("ep={endpoint}").into_bytes());
        pkt
    }

    async fn approve(ctx: &ServerCtx, endpoint: &str) {
        let id = ctx.bootstrap_registry.ensure_includable_id(endpoint).await;
        ctx.bootstrap_registry.approve_inclusion(id).await;
    }

    #[tokio::test]
    async fn approved_bootstrap_starts_write_phase_only_after_reply() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        approve(&ctx, "bs-device").await;
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut service = MessageHandler::new(ctx);

        let reply = service
            .call(InboundMessage {
                addr: device.local_addr().unwrap(),
                packet: bootstrap_packet("bs-device", 0x0020),
            })
            .await
            .unwrap();

        let response = reply.response.as_ref().expect("ACK must be in the reply");
        assert!(!response.encrypted);
        let ack = Packet::from_bytes(&response.bytes).unwrap();
        assert_eq!(ack.header.code, MessageClass::Response(Status::Changed));
        let mut buf = [0u8; MAX_PACKET];
        let early = tokio::time::timeout(Duration::from_millis(50), device.recv_from(&mut buf));
        assert!(
            early.await.is_err(),
            "nothing may reach the device before the reply"
        );
        assert!(
            reply.take_follow_up().is_some(),
            "write phase follows reply"
        );
    }

    // Coalesce-layer tests exercise the production layer with service_fn mocks.

    use coap_lite::block_handler::BlockValue;
    use std::sync::atomic::AtomicUsize;
    use tower::Layer as _;

    fn counted_service<F>(
        f: F,
    ) -> (
        impl Service<InboundMessage, Response = Reply, Error = ServerError, Future = impl Send> + Clone,
        Arc<AtomicUsize>,
    )
    where
        F: Fn(usize) -> std::result::Result<Reply, ServerError> + Clone + Send + 'static,
    {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let svc = tower::service_fn(move |_msg: InboundMessage| {
            let f = f.clone();
            let attempt = c.fetch_add(1, Ordering::SeqCst);
            async move { f(attempt) }
        });
        (svc, calls)
    }

    fn message(peer: &str, kind: MessageType, mid: u16) -> InboundMessage {
        let mut packet = Packet::new();
        packet.header.set_type(kind);
        packet.header.message_id = mid;
        InboundMessage {
            addr: peer.parse().unwrap(),
            packet,
        }
    }

    fn coalesce_msg(peer: &str, mid: u16) -> InboundMessage {
        message(peer, MessageType::Confirmable, mid)
    }

    #[test]
    fn coalesce_error_mapping() {
        assert!(matches!(
            ServerError::from(CoalesceError::Service(ServerError::Handler("x".into()))),
            ServerError::Handler(_)
        ));
        assert!(matches!(
            ServerError::from(CoalesceError::<ServerError>::LeaderCancelled),
            ServerError::CoalesceLeaderCancelled
        ));
        assert!(matches!(
            ServerError::from(CoalesceError::<ServerError>::RecvError),
            ServerError::CoalesceRecv
        ));
    }

    #[tokio::test]
    async fn coalesce_distinct_keys_not_coalesced() {
        let (inner, calls) = counted_service(|_| Ok(Reply::default()));
        let mut svc = coap_coalesce_layer().layer(inner);

        for msg in [
            coalesce_msg("10.0.0.1:1234", 0x0001),
            coalesce_msg("10.0.0.1:1234", 0x0002),
            coalesce_msg("10.0.0.2:1234", 0x0001),
        ] {
            svc.ready().await.unwrap().call(msg).await.unwrap();
        }

        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn coalesce_concurrent_duplicates_invoke_service_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let notify = Arc::new(tokio::sync::Notify::new());
        let n = Arc::clone(&notify);

        // The leader blocks until notified so the duplicate can join it.
        let inner = tower::service_fn(move |_msg: InboundMessage| {
            let c = Arc::clone(&c);
            let n = Arc::clone(&n);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                n.notified().await;
                Ok::<Reply, ServerError>(Reply::default())
            }
        });

        let svc = coap_coalesce_layer().layer(inner);
        let mut svc1 = svc.clone();
        let mut svc2 = svc.clone();

        let leader = tokio::spawn(async move {
            svc1.ready()
                .await
                .unwrap()
                .call(coalesce_msg("10.0.0.1:1234", 0xBEEF))
                .await
        });
        tokio::task::yield_now().await;
        let waiter = tokio::spawn(async move {
            svc2.ready()
                .await
                .unwrap()
                .call(coalesce_msg("10.0.0.1:1234", 0xBEEF))
                .await
        });
        tokio::task::yield_now().await;

        notify.notify_one();

        assert!(leader.await.unwrap().is_ok());
        assert!(waiter.await.unwrap().is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ack_with_mid_of_pending_request_reaches_handler() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let release = Arc::new(tokio::sync::Notify::new());
        let r = Arc::clone(&release);
        // Device requests block until released; ACKs return at once.
        let inner = tower::service_fn(move |msg: InboundMessage| {
            let c = Arc::clone(&c);
            let r = Arc::clone(&r);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                if msg.packet.header.get_type() == MessageType::Confirmable {
                    r.notified().await;
                }
                Ok::<Reply, ServerError>(Reply::default())
            }
        });
        let mut svc = coap_stack(inner);

        let request =
            svc.ready()
                .await
                .unwrap()
                .call(message("10.0.0.1:1234", MessageType::Confirmable, 7));
        let request = tokio::spawn(request);
        tokio::task::yield_now().await;
        let ack = svc.ready().await.unwrap().call(message(
            "10.0.0.1:1234",
            MessageType::Acknowledgement,
            7,
        ));

        tokio::time::timeout(Duration::from_secs(1), ack)
            .await
            .expect("ACK must not wait for the device request")
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        release.notify_one();
        request.await.unwrap().unwrap();
    }

    // Cache-layer tests exercise the production layer with service_fn mocks.

    #[tokio::test]
    async fn cache_hit_does_not_call_service_again() {
        let (inner, calls) = counted_service(|_| Ok(Reply::default()));
        let mut svc = coap_cache_layer().layer(inner);
        let msg = coalesce_msg("10.0.0.1:5683", 0x0001);

        svc.ready().await.unwrap().call(msg.clone()).await.unwrap();
        svc.ready().await.unwrap().call(msg).await.unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cache_distinct_keys_each_call_service() {
        let (inner, calls) = counted_service(|_| Ok(Reply::default()));
        let mut svc = coap_cache_layer().layer(inner);

        for msg in [
            coalesce_msg("10.0.0.1:5683", 0x0001),
            coalesce_msg("10.0.0.1:5683", 0x0002),
            coalesce_msg("10.0.0.2:5683", 0x0001),
        ] {
            svc.ready().await.unwrap().call(msg).await.unwrap();
        }

        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn cache_errors_are_not_cached() {
        let (inner, calls) = counted_service(|_| Err(ServerError::Handler("x".into())));
        let mut svc = coap_cache_layer().layer(inner);
        let msg = coalesce_msg("10.0.0.1:5683", 0xABCD);

        let _ = svc.ready().await.unwrap().call(msg.clone()).await;
        let _ = svc.ready().await.unwrap().call(msg).await;

        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cache_entry_expires_after_ttl() {
        let (inner, calls) = counted_service(|_| Ok(Reply::default()));
        let short_ttl = DedupCacheLayer::new(Duration::from_millis(50));
        let mut svc = short_ttl.layer(inner);
        let msg = coalesce_msg("10.0.0.1:5683", 0xFACE);

        svc.ready().await.unwrap().call(msg.clone()).await.unwrap();
        svc.ready().await.unwrap().call(msg.clone()).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(100)).await;

        svc.ready().await.unwrap().call(msg).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn ack_with_mid_of_cached_request_reaches_handler() {
        let (inner, calls) = counted_service(|_| Ok(Reply::default()));
        let mut svc = coap_stack(inner);

        for kind in [
            MessageType::Confirmable,
            MessageType::Acknowledgement,
            MessageType::Reset,
        ] {
            let msg = message("10.0.0.1:5683", kind, 7);
            svc.ready().await.unwrap().call(msg).await.unwrap();
        }

        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn request_with_mid_of_earlier_ack_reaches_handler() {
        let (inner, calls) = counted_service(|_| Ok(Reply::default()));
        let mut svc = coap_stack(inner);

        for kind in [MessageType::Acknowledgement, MessageType::Confirmable] {
            let msg = message("10.0.0.1:5683", kind, 7);
            svc.ready().await.unwrap().call(msg).await.unwrap();
        }

        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn retransmitted_approved_bootstrap_gets_cached_ack() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        approve(&ctx, "bs-device").await;
        let mut svc = coap_service(ctx);
        let msg = InboundMessage {
            addr: peer(),
            packet: bootstrap_packet("bs-device", 0x0021),
        };

        let first = svc.ready().await.unwrap().call(msg.clone()).await.unwrap();
        let again = svc.ready().await.unwrap().call(msg).await.unwrap();

        assert!(first.take_follow_up().is_some());
        assert!(again.take_follow_up().is_none(), "write phase starts once");
        let again = again.response.expect("a lost ACK must be sent again");
        assert_eq!(first.response.unwrap().bytes, again.bytes);
    }

    async fn call(
        svc: &mut CoapService,
        msg: InboundMessage,
    ) -> std::result::Result<Reply, ServerError> {
        svc.ready().await?.call(msg).await
    }

    fn block1_post(mid: u16, num: usize, more: bool, payload: &[u8]) -> InboundMessage {
        let mut msg = message("10.0.0.1:5683", MessageType::Confirmable, mid);
        msg.packet.header.code = MessageClass::Request(Method::Post);
        msg.packet.add_option(CoapOption::UriPath, b"dp".to_vec());
        msg.packet
            .add_option_as(CoapOption::Block1, BlockValue::new(num, more, 16).unwrap());
        msg.packet.payload = payload.to_vec();
        msg
    }

    #[tokio::test]
    async fn late_duplicate_block_does_not_corrupt_next_transfer() {
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let b = Arc::clone(&bodies);
        let inner = tower::service_fn(move |msg: InboundMessage| {
            b.lock().unwrap().push(msg.packet.payload.clone());
            let response = encrypted_response(msg.addr, &msg.packet, Status::Changed, None);
            async move { Ok::<_, ServerError>(Reply::from(Some(response.unwrap()))) }
        });
        let mut svc = coap_stack(inner);
        let a = [[b'a'; 16], [b'b'; 16], [b'c'; 16], [b'd'; 16]];
        for (num, chunk) in a.iter().enumerate() {
            call(&mut svc, block1_post(num as u16 + 1, num, num < 3, chunk))
                .await
                .unwrap();
        }
        // Late retransmission of block 2 after the transfer completed.
        call(&mut svc, block1_post(3, 2, true, &a[2]))
            .await
            .unwrap();

        call(&mut svc, block1_post(10, 0, true, &[b'x'; 16]))
            .await
            .unwrap();
        call(&mut svc, block1_post(11, 1, false, &[b'y'; 16]))
            .await
            .unwrap();

        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[1], [[b'x'; 16], [b'y'; 16]].concat());
    }

    #[test]
    fn failed_request_is_answered_with_internal_server_error() {
        let request = registration_packet(0x0030);

        let reply = internal_error_reply(&request, peer()).expect("CON gets a reply");

        let response = reply.response.expect("5.00 response");
        assert!(response.encrypted);
        let pkt = Packet::from_bytes(&response.bytes).unwrap();
        assert_eq!(pkt.header.message_id, 0x0030);
        assert_eq!(
            pkt.header.code,
            MessageClass::Response(Status::InternalServerError)
        );
    }

    #[test]
    fn failed_bootstrap_is_answered_unencrypted() {
        let reply = internal_error_reply(&bootstrap_packet("ep", 1), peer()).unwrap();
        assert!(!reply.response.unwrap().encrypted);
    }

    #[test]
    fn failed_ack_handling_gets_no_reply() {
        let mut ack = message("10.0.0.1:5683", MessageType::Acknowledgement, 1).packet;
        ack.header.code = MessageClass::Response(Status::Changed);
        assert!(internal_error_reply(&ack, peer()).is_none());
    }

    #[tokio::test]
    async fn unsupported_method_is_answered_with_method_not_allowed() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut service = MessageHandler::new(ctx);
        let mut get = registration_packet(0x0040);
        get.header.code = MessageClass::Request(Method::Get);

        let reply = service
            .call(InboundMessage {
                addr: peer(),
                packet: get,
            })
            .await
            .unwrap();

        let pkt = Packet::from_bytes(&reply.response.unwrap().bytes).unwrap();
        assert_eq!(
            pkt.header.code,
            MessageClass::Response(Status::MethodNotAllowed)
        );
    }

    #[tokio::test]
    async fn ping_is_answered_with_reset() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut service = MessageHandler::new(ctx);
        let mut ping = Packet::new();
        ping.header.set_type(MessageType::Confirmable);
        ping.header.code = MessageClass::Empty;
        ping.header.message_id = 0x0041;

        let reply = service
            .call(InboundMessage {
                addr: peer(),
                packet: ping,
            })
            .await
            .unwrap();

        let pkt = Packet::from_bytes(&reply.response.unwrap().bytes).unwrap();
        assert_eq!(pkt.header.get_type(), MessageType::Reset);
        assert_eq!(pkt.header.message_id, 0x0041);
        assert_eq!(pkt.header.code, MessageClass::Empty);
    }

    const EXCHANGE_MID: u16 = 7;
    const EXCHANGE_TOKEN: [u8; 2] = [0xAA, 0xBB];

    fn ack_packet(kind: MessageType) -> Packet {
        let mut pkt = Packet::new();
        pkt.header.set_type(kind);
        pkt.header.code = MessageClass::Response(Status::Changed);
        pkt.header.message_id = EXCHANGE_MID;
        pkt.set_token(EXCHANGE_TOKEN.to_vec());
        pkt
    }

    async fn awaiting_exchange(ctx: &ServerCtx) -> oneshot::Receiver<Packet> {
        let token = token_array(&EXCHANGE_TOKEN);
        ctx.client_acks
            .expect_ack(peer(), EXCHANGE_MID, token)
            .await
    }

    async fn deliver(service: &mut MessageHandler, addr: SocketAddr, packet: Packet) {
        service.call(InboundMessage { addr, packet }).await.unwrap();
    }

    #[tokio::test]
    async fn ack_from_other_peer_is_not_routed_to_exchange() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut exchange = awaiting_exchange(&ctx).await;
        let mut service = MessageHandler::new(ctx);
        let other: SocketAddr = "127.0.0.1:5999".parse().unwrap();

        for addr in [other, peer()] {
            deliver(&mut service, addr, ack_packet(MessageType::Acknowledgement)).await;
            assert_eq!(exchange.try_recv().is_ok(), addr == peer());
        }
    }

    #[tokio::test]
    async fn ack_with_other_mid_is_not_routed_to_exchange() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut exchange = awaiting_exchange(&ctx).await;
        let mut service = MessageHandler::new(ctx);

        // For example a late duplicate ACK of the previous block.
        let mut stale = ack_packet(MessageType::Acknowledgement);
        stale.header.message_id = EXCHANGE_MID - 1;
        deliver(&mut service, peer(), stale).await;
        assert!(exchange.try_recv().is_err());

        deliver(
            &mut service,
            peer(),
            ack_packet(MessageType::Acknowledgement),
        )
        .await;
        assert!(exchange.try_recv().is_ok());
    }

    #[tokio::test]
    async fn ack_with_other_token_is_not_routed_to_exchange() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut exchange = awaiting_exchange(&ctx).await;
        let mut service = MessageHandler::new(ctx);

        let mut foreign = ack_packet(MessageType::Acknowledgement);
        foreign.set_token(vec![0x01]);
        deliver(&mut service, peer(), foreign).await;

        assert!(matches!(
            exchange.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn reset_without_token_fails_exchange() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut exchange = awaiting_exchange(&ctx).await;
        let mut service = MessageHandler::new(ctx);

        // RFC 7252 §4.2: a RST is an empty message matched by Message ID.
        let mut rst = Packet::new();
        rst.header.set_type(MessageType::Reset);
        rst.header.message_id = EXCHANGE_MID;
        deliver(&mut service, peer(), rst).await;

        assert!(matches!(
            exchange.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
    }

    #[tokio::test]
    async fn reset_from_other_peer_keeps_exchange() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut exchange = awaiting_exchange(&ctx).await;
        let mut service = MessageHandler::new(ctx);
        let other: SocketAddr = "127.0.0.1:5999".parse().unwrap();

        deliver(&mut service, other, ack_packet(MessageType::Reset)).await;

        assert!(matches!(
            exchange.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
    }

    fn separate_response(kind: MessageType) -> Packet {
        let mut pkt = Packet::new();
        pkt.header.set_type(kind);
        pkt.header.code = MessageClass::Response(Status::Content);
        pkt.header.message_id = 0x0077;
        pkt.set_token(EXCHANGE_TOKEN.to_vec());
        pkt
    }

    #[tokio::test]
    async fn empty_ack_reaches_exchange() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut exchange = awaiting_exchange(&ctx).await;
        let mut service = MessageHandler::new(ctx);

        // RFC 7252 §5.2.2: an empty ACK announces a separate response.
        let mut empty_ack = Packet::new();
        empty_ack.header.set_type(MessageType::Acknowledgement);
        empty_ack.header.code = MessageClass::Empty;
        empty_ack.header.message_id = EXCHANGE_MID;
        deliver(&mut service, peer(), empty_ack).await;

        assert_eq!(
            exchange.try_recv().unwrap().header.code,
            MessageClass::Empty
        );
    }

    #[tokio::test]
    async fn separate_response_is_delivered_and_acknowledged() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let token = token_array(&EXCHANGE_TOKEN);
        let mut exchange = ctx.client_acks.expect_response(peer(), token).await;
        let mut service = MessageHandler::new(ctx);

        let reply = service
            .call(InboundMessage {
                addr: peer(),
                packet: separate_response(MessageType::Confirmable),
            })
            .await
            .unwrap();

        let response = exchange.try_recv().expect("response reaches the exchange");
        assert_eq!(
            response.header.code,
            MessageClass::Response(Status::Content)
        );
        let ack = Packet::from_bytes(&reply.response.unwrap().bytes).unwrap();
        assert_eq!(ack.header.get_type(), MessageType::Acknowledgement);
        assert_eq!(ack.header.code, MessageClass::Empty);
        assert_eq!(ack.header.message_id, 0x0077);
    }

    #[tokio::test]
    async fn unexpected_separate_response_is_reset() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let mut service = MessageHandler::new(ctx);

        let reply = service
            .call(InboundMessage {
                addr: peer(),
                packet: separate_response(MessageType::Confirmable),
            })
            .await
            .unwrap();

        let rst = Packet::from_bytes(&reply.response.unwrap().bytes).unwrap();
        assert_eq!(rst.header.get_type(), MessageType::Reset);
        assert_eq!(rst.header.message_id, 0x0077);
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_handler_times_out_with_internal_server_error() {
        let inner = tower::service_fn(|_msg: InboundMessage| async {
            std::future::pending::<()>().await;
            Ok::<Reply, ServerError>(Reply::default())
        });
        let mut svc = coap_stack(inner);
        let mut request = registration_packet(0x0060);
        request.header.message_id = 0x0060;

        let reply = call(
            &mut svc,
            InboundMessage {
                addr: peer(),
                packet: request,
            },
        )
        .await
        .unwrap();

        let pkt = Packet::from_bytes(&reply.response.unwrap().bytes).unwrap();
        assert_eq!(
            pkt.header.code,
            MessageClass::Response(Status::InternalServerError)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn bootstrap_reads_security_object_in_follow_up() {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut service = MessageHandler::new(ctx);

        let reply = service
            .call(InboundMessage {
                addr: device.local_addr().unwrap(),
                packet: bootstrap_packet("new-device", 0x0022),
            })
            .await
            .unwrap();

        let follow_up = reply.take_follow_up().expect("GET /0/0 follows reply");
        follow_up.await;
        let mut buf = [0u8; MAX_PACKET];
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), device.recv_from(&mut buf))
            .await
            .expect("GET /0/0 sent")
            .unwrap();
        let get = Packet::from_bytes(&buf[..len]).unwrap();
        assert_eq!(get.header.code, MessageClass::Request(Method::Get));
    }

    /// Runs the bootstrap of a device without cached certificate and returns
    /// all GET /0/0 datagrams the device got.
    async fn security_object_reads(answer_first: bool) -> Vec<Packet> {
        let (ctx, _tmp, _rx) = test_ctx().await;
        let bootstrap_registry = ctx.bootstrap_registry.clone();
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut service = MessageHandler::new(ctx);
        let reply = service
            .call(InboundMessage {
                addr: device.local_addr().unwrap(),
                packet: bootstrap_packet("new-device", 0x0023),
            })
            .await
            .unwrap();
        let reads = tokio::spawn(reply.take_follow_up().unwrap());

        let mut buf = [0u8; MAX_PACKET];
        let mut gets = Vec::new();
        if answer_first {
            let (len, _) = device.recv_from(&mut buf).await.unwrap();
            let get = Packet::from_bytes(&buf[..len]).unwrap();
            bootstrap_registry
                .complete(&token_array(get.get_token()), Vec::new())
                .await;
            gets.push(get);
        }
        reads.await.unwrap();
        // Drain with real time: paused time plus socket IO races.
        tokio::time::resume();
        while let Ok(Ok((len, _))) =
            tokio::time::timeout(Duration::from_millis(50), device.recv_from(&mut buf)).await
        {
            gets.push(Packet::from_bytes(&buf[..len]).unwrap());
        }
        gets
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_security_object_read_is_retransmitted() {
        let gets = security_object_reads(false).await;

        assert_eq!(gets.len(), BOOTSTRAP_MAX_RETRANSMIT as usize + 1);
        let mid = gets[0].header.message_id;
        assert!(gets.iter().all(|get| get.header.message_id == mid));
    }

    #[tokio::test(start_paused = true)]
    async fn answered_security_object_read_is_not_retransmitted() {
        let gets = security_object_reads(true).await;

        assert!(gets.len() < BOOTSTRAP_MAX_RETRANSMIT as usize + 1);
    }

    #[tokio::test]
    async fn busy_device_cannot_evict_other_devices_cache_entries() {
        let (inner, calls) = counted_service(|_| Ok(Reply::default()));
        let mut svc = coap_stack(inner);
        let quiet = message("10.0.0.1:5683", MessageType::Confirmable, 1);

        call(&mut svc, quiet.clone()).await.unwrap();
        for mid in 0..1100 {
            let busy = message("10.0.0.2:5683", MessageType::Confirmable, mid);
            call(&mut svc, busy).await.unwrap();
        }
        let before = calls.load(Ordering::SeqCst);
        call(&mut svc, quiet).await.unwrap();

        assert_eq!(
            calls.load(Ordering::SeqCst),
            before,
            "retransmission must still be answered from the cache"
        );
    }
}
