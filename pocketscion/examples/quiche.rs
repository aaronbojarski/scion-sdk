// Copyright 2025 Anapaya Systems
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Simple end-to-end example using PocketScion and a ScionStack
//!
//! ## Overview
//!
//! 1. Starts a Pocket SCION runtime using topology defined in [example_topology].
//! 2. Creates a Server, which uses the ScionStack to listen for incoming connections.
//! 3. Creates a Client, which uses the ScionStack to connect to the Server.
//!
//! ------------------------
#![doc = include_str!("server_client.drawio.svg")]
//! ------------------------
//!
//! The ScionStack is a virtual network Stack, providing Scion enabled UDP sockets.
//! See: [scion_stack::scionstack::quic::ScionAsyncUdpSocket].
//!
//! A ScionAsyncUdpSocket can send/receive unreliable packets through a SCION network.
//! The [scion_stack::scionstack::quic::Endpoint] is a QUIC endpoint which uses this socket as its
//! transport.
//!
//! [PocketScionRuntime] is used to simulate a full SCION network. It provides:
//! - 1-n SCION Network Access Points (SNAPs) - allowing clients from the public internet to
//!   securely connect to the SCION network.
//! - A SCION Network Topology, which defines Autonomous Systems (ASes) and how they are connected.

use std::{
    fs::File,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use anyhow::Context;
use bytes::{Bytes, BytesMut};
use derive_more::Deref;
use ipnet::IpNet;
use pocketscion::{
    addr_to_http_url, io_config,
    network::scion::topology::{ScionAs, ScionTopology},
    runtime::{PocketScionRuntime, PocketScionRuntimeBuilder},
    state::SharedPocketScionState,
};
use quinn::{EndpointConfig, crypto::rustls::QuicClientConfig, rustls::RootCertStore};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use scion_proto::address::IsdAsn;
use scion_sdk_utils::test::install_rustls_crypto_provider;
use scion_stack::{
    quic::{QuinnConn, ScionQuinnConn},
    scionstack::ScionStackBuilder,
};
use serde::{Deserialize, Serialize};
use snap_tokens::snap_token::dummy_snap_token;
use tokio::{select, time::interval, try_join};
use tracing::{Instrument, debug, error, info, info_span, level_filters::LevelFilter, trace, warn};
use url::Url;
use utoipa::openapi::info;

use std::collections::HashMap;

use ring::rand::*;

use tokio::sync::mpsc;

const MAX_DATAGRAM_SIZE: usize = 1300;

// New lightweight message types for UDP ingress/egress queues.
#[derive(Debug)]
struct InboundUdp {
    data: Bytes,
    from: scion_proto::address::SocketAddr,
}

#[derive(Debug)]
struct OutboundUdp {
    data: Bytes,
    to: scion_proto::address::SocketAddr,
}

struct PartialResponse {
    body: Vec<u8>,

    written: usize,
}

struct Client {
    conn: quiche::Connection,

    partial_responses: HashMap<u64, PartialResponse>,

    // SCION peer address to send responses to.
    peer: scion_proto::address::SocketAddr,
}

type ClientMap = HashMap<quiche::ConnectionId<'static>, Client>;
const MESSAGE_PADDING: usize = 1000;

const LOG_INTERVAL_MS: u64 = 1000;
const SEND_INTERVAL_US: u64 = 1; // in microseconds

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    test_log::tracing_subscriber::fmt()
        .with_max_level(LevelFilter::DEBUG)
        .init();

    let stat_tracker = Stats::default();

    install_rustls_crypto_provider();

    // Config
    let cfg = ExampleConfig {
        pocket_scion: PocketScionConfig {
            topology: example_topology()?,
            scion_access_points: vec![
                SnapConfig {
                    name: "server_snap".to_string(),
                    listening_addr: "127.0.0.1:10001".parse()?,
                    data_planes: vec![DataPlaneConfig {
                        listening_addr: "127.0.0.1:10002".parse()?,
                        isd_as: "2-2".parse()?,
                        address_range: vec!["10.1.0.0/24".parse()?],
                    }],
                },
                SnapConfig {
                    name: "client_snap".to_string(),
                    listening_addr: "127.0.0.1:10003".parse()?,
                    data_planes: vec![DataPlaneConfig {
                        listening_addr: "127.0.0.1:10004".parse()?,
                        isd_as: "2-1".parse()?,
                        address_range: vec!["10.2.0.0/24".parse()?],
                    }],
                },
            ],
        },
        server: ServerConfig {
            bind_port: 20001,
            use_snap: "server_snap".to_string(),
        },
        client: ClientConfig {
            use_snap: "client_snap".to_string(),
        },
    };

    //##############################################
    // Start Pocket SCION

    let _pocket_scion_runtime = {
        tracing::info!("Starting Pocket SCION runtime...");

        // Pocket SCIONs state is separated from IO Configuration to allow sharing the state
        // between multiple runtimes/machines/systems e.g. for testing purposes.
        let mut system_state = SharedPocketScionState::new(SystemTime::now());
        let io_config = io_config::SharedPocketScionIoConfig::new();

        // Set the topology
        system_state.set_topology(cfg.pocket_scion.topology.clone());

        // Create SCION Network Access Points (SNAPs)
        for snap in &cfg.pocket_scion.scion_access_points {
            // Add a new SNAP to the system state
            let snap_id = system_state.add_snap();

            // Then add an IO config to declare how this control plane can be reached
            io_config.set_snap_control_addr(snap_id, snap.listening_addr);

            for data_plane in &snap.data_planes {
                // Add the SNAP data plane to the system state
                let dataplane_id = system_state.add_snap_data_plane(
                    snap_id,
                    data_plane.isd_as,
                    data_plane.address_range.clone(),
                    ChaCha8Rng::seed_from_u64(10),
                );

                // Add an IO config
                io_config.set_snap_data_plane_addr(dataplane_id, data_plane.listening_addr);
            }
        }

        // Finally we create the PocketScionRuntime
        let rt: PocketScionRuntime = PocketScionRuntimeBuilder::new()
            .with_system_state(system_state.into_state())
            .with_io_config(io_config.into_state())
            .with_mgmt_listen_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 8082)))
            .start()
            .await
            .context("error starting Pocket SCION runtime")?;

        tracing::info!("Pocket SCION runtime started");

        rt
    };

    //##############################################
    // Setup the Server

    let (server_task, server_address, server_certificate) = async {
        // Create our SCION network stack - using the SNAP for the server as the Underlay
        let server_network_stack =
            ScionStackBuilder::new(cfg.get_snap_control_plane_host(&cfg.server.use_snap)?)
                .with_auth_token(dummy_snap_token())
                .build()
                .in_current_span()
                .await
                .context("error building server SCION stack")?;

        // Generate simple QUICK server config
        let (server_certificate, server_config) =
            scion_sdk_utils::test::generate_cert([42u8; 32], vec!["localhost".into()], vec![]);

        // Since we did not request a specific address, the SNAP will assign one
        let server_addr = server_network_stack
            .local_addresses()
            .first()
            .cloned()
            .context("server did not get any address assigned")?;

        let server_address =
            scion_proto::address::SocketAddr::new(server_addr.into(), cfg.server.bind_port);

        tracing::info!("Binding Server to: {:?}", server_address);

        let server_socket = server_network_stack
            .bind(Some(server_address))
            .await
            .context("error binding server socket")?;

        // The given Endpoint is a normal Quic endpoint
        let server_task =
            tokio::spawn(server_loop(server_socket, stat_tracker.clone()).in_current_span());

        tracing::info!("Server listening on: {}", server_address);

        anyhow::Ok((server_task, server_address, server_certificate))
    }
    .instrument(info_span!("server"))
    .await?;

    //##############################################
    // Setup the Client

    let client_task = async {
        // Create the SCION network stack - using the SNAP for the client as the underlay
        let client_network_stack =
            ScionStackBuilder::new(cfg.get_snap_control_plane_host(&cfg.client.use_snap)?)
                .with_auth_token(dummy_snap_token())
                .build()
                .in_current_span()
                .await
                .context("error building client SCION stack")?;

        let addr = client_network_stack
            .local_addresses()
            .first()
            .cloned()
            .context("client did not get any address assigned")?;
        tracing::info!("Client address: {}", addr);

        // Create a QUIC endpoint on top of the SCION network stack
        let mut client_socket = client_network_stack
            .bind(None)
            .await
            .context("error binding client socket")?;

        // Create a quic config
        let mut roots = RootCertStore::empty();
        roots
            .add(server_certificate)
            .context("error adding server certificate to root store")?;

        tracing::info!(
            "Client {} connecting to server at: {}",
            addr,
            server_address
        );

        tracing::info!("Client connected to server");
        anyhow::Ok(tokio::task::spawn(
            client_loop(client_socket, server_address, stat_tracker.clone()).in_current_span(),
        ))
    }
    .instrument(info_span!("client"))
    .await?;

    //##############################################
    // Logging

    let mut log_interval = interval(Duration::from_millis(LOG_INTERVAL_MS));
    let log_task = tokio::spawn(async move {
        loop {
            log_interval.tick().await;
            stat_tracker.print_stats();
        }
    });

    match try_join!(client_task, server_task, log_task) {
        Ok(_) => {
            unreachable!("Exited all loop tasks")
        }
        Err(e) => {
            tracing::error!("Some task failed: {:?}", e);
        }
    }

    Ok(())
}

async fn server_loop(server_socket: scion_stack::scionstack::UdpScionSocket, stats: Stats) {
    // Bounded channels for moving datagrams between the IO loop and the QUIC handler task.
    let (in_tx, in_rx) = mpsc::channel::<InboundUdp>(1024);
    let (out_tx, mut out_rx) = mpsc::channel::<OutboundUdp>(1024);

    // Spawn the task that handles all QUIC-related work.
    tokio::spawn(quic_task(in_rx, out_tx.clone(), server_socket.local_addr()));

    // IO loop: waits for incoming packets on the SCION socket and
    // for outgoing packets from the QUIC task.
    loop {
        let mut rdata = BytesMut::zeroed(MAX_DATAGRAM_SIZE);
        let mut path_buffer = BytesMut::zeroed(1024);

        tokio::select! {
            // Inbound from network -> forward to QUIC task.
            res = server_socket.recv_from_with_path(&mut rdata, &mut path_buffer) => {
                match res {
                    Ok((received_len, sender_addr, _path)) => {
                        if received_len == 0 {
                            continue;
                        }
                        let pkt = InboundUdp {
                            data: Bytes::copy_from_slice(&rdata[..received_len]),
                            from: sender_addr,
                        };

                        if in_tx.send(pkt).await.is_ok() {
                            stats.server_rx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.server_rx_bytes.fetch_add(received_len as u64, Ordering::Relaxed);
                        } else {
                            tracing::warn!("QUIC task dropped inbound channel; stopping server loop");
                            break;
                        }
                        tracing::info!("Server received UDP packet from {}", sender_addr);
                    }
                    Err(e) => {
                        tracing::error!("recv_from_with_path failed: {e:?}");
                        // Continue instead of break to keep serving, unless you prefer to return.
                    }
                }
            }

            // Outbound from QUIC task -> send on SCION socket.
            msg = out_rx.recv() => {
                match msg {
                    Some(OutboundUdp { data, to }) => {
                        if let Err(e) = server_socket.send_to(&data, to).await {
                            tracing::error!("send_to failed: {e:?}");
                        } else {
                            stats.server_tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.server_tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                        }
                        tracing::info!("Server sent UDP packet to {}", to);

                    }
                    None => {
                        tracing::warn!("QUIC task closed outbound channel; stopping server loop");
                        break;
                    }
                }
            }
        }
    }
}

async fn quic_task(
    mut in_rx: mpsc::Receiver<InboundUdp>,
    out_tx: mpsc::Sender<OutboundUdp>,
    _local_address: scion_proto::address::SocketAddr,
) {
    // Configure quiche.
    let mut qcfg = match quiche::Config::new(quiche::PROTOCOL_VERSION) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("quiche::Config creation failed: {e:?}");
            return;
        }
    };

    // Minimal ALPN for HTTP/0.9 over QUIC.
    if let Err(e) = qcfg.set_application_protos(&[b"hq"]) {
        tracing::error!("failed to set ALPN: {e:?}");
        return;
    }

    qcfg.load_cert_chain_from_pem_file("cert.pem").unwrap();
    qcfg.load_priv_key_from_pem_file("key.pem").unwrap();

    qcfg.verify_peer(false);
    qcfg.set_max_idle_timeout(30_000); // 30s
    qcfg.set_initial_max_data(10_000_000);
    qcfg.set_initial_max_stream_data_bidi_local(1_000_000);
    qcfg.set_initial_max_stream_data_bidi_remote(1_000_000);
    qcfg.set_initial_max_streams_bidi(100);
    qcfg.set_initial_max_streams_uni(0);
    qcfg.set_disable_active_migration(true);
    qcfg.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    qcfg.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);

    // Connection table keyed by the server-chosen SCID (what peers use as DCID).
    let mut clients: ClientMap = HashMap::new();

    // Map the client's original DCID (from its Initial) to our server SCID.
    // This lets us process additional coalesced Initials before the client switches DCID.
    let mut odcid_to_scid: HashMap<quiche::ConnectionId<'static>, quiche::ConnectionId<'static>> =
        HashMap::new();

    // Scratch buffers.
    let mut out_buf = [0u8; MAX_DATAGRAM_SIZE];

    // Random for generating server SCIDs.
    let rng = ring::rand::SystemRandom::new();

    // Dummy socket addrs for RecvInfo (quiche uses these for path metadata only).
    let dummy_local: std::net::SocketAddr = "0.0.0.0:0".parse().unwrap();
    let dummy_peer: std::net::SocketAddr = "0.0.0.0:0".parse().unwrap();

    while let Some(InboundUdp { data, from }) = in_rx.recv().await {
        tracing::info!("Server QUIC task received UDP packet from {}", from);

        // Parse QUIC header to route/handle the packet.
        let mut data_vec = data.to_vec();
        let hdr = match quiche::Header::from_slice(&mut data_vec[..], 16) {
            Ok(h) => h,
            Err(e) => {
                tracing::debug!("dropping non-QUIC or malformed datagram: {e:?}");
                continue;
            }
        };

        tracing::debug!(
            "Parsed QUIC header: ty={:?} version={}",
            hdr.ty,
            hdr.version
        );

        // Only send Version Negotiation in response to an Initial with an unsupported version.
        if hdr.ty == quiche::Type::Initial && !quiche::version_is_supported(hdr.version) {
            tracing::debug!("sending version negotiation");
            match quiche::negotiate_version(&hdr.scid, &hdr.dcid, &mut out_buf) {
                Ok(len) => {
                    let _ = out_tx
                        .send(OutboundUdp {
                            data: Bytes::copy_from_slice(&out_buf[..len]),
                            to: from,
                        })
                        .await;
                }
                Err(e) => tracing::warn!("failed to build version negotiation: {e:?}"),
            }
            continue;
        }

        tracing::debug!(
            "QUIC packet: scid={:?} dcid={:?} type={:?}",
            hdr.scid,
            hdr.dcid,
            hdr.ty
        );

        // Determine which connection this packet belongs to.
        let mut cid_key_opt: Option<quiche::ConnectionId<'static>> = None;

        // Owned DCID from the packet (what the client thinks is our SCID).
        let dcid_owned = quiche::ConnectionId::from_vec(hdr.dcid.as_ref().to_vec());
        tracing::debug!("Packet DCID (server SCID): {:?}", dcid_owned);

        // 1) If we already mapped the client's original DCID to our SCID, use that.
        if let Some(mapped_scid) = odcid_to_scid.get(&dcid_owned) {
            cid_key_opt = Some(mapped_scid.clone());
        }

        // print all keys within clients for debugging
        tracing::debug!("Current client connections:");
        for (cid, client) in &clients {
            tracing::debug!(" - {:?}: {:?}", cid, client.peer);
        }

        // 2) If there's already a connection keyed by this DCID, use it.
        if cid_key_opt.is_none() && clients.contains_key(&dcid_owned) {
            cid_key_opt = Some(dcid_owned.clone());
        }

        // 3) Otherwise, if this is an Initial, create a new connection.
        if cid_key_opt.is_none() {
            if hdr.ty != quiche::Type::Initial {
                tracing::debug!("non-Initial packet for unknown connection; dropping");
                continue;
            }

            // Create a fresh server-chosen connection ID (SCID).
            let mut scid_bytes = [0u8; 16];
            if let Err(e) = rng.fill(&mut scid_bytes) {
                tracing::error!("rng.fill failed: {e:?}");
                continue;
            }
            let scid = quiche::ConnectionId::from_ref(&scid_bytes);
            let scid_owned = quiche::ConnectionId::from_vec(scid.as_ref().to_vec());

            // Accept the connection (no stateless retry).
            let local = dummy_local;
            let peer = dummy_peer;
            let conn = match quiche::accept(&scid, Some(&hdr.dcid), local, peer, &mut qcfg) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("quiche::accept failed: {e:?}");
                    continue;
                }
            };

            tracing::debug!("New connection accepted: SCID={:?}", scid_owned.clone());
            clients.insert(
                scid_owned.clone(),
                Client {
                    conn,
                    partial_responses: HashMap::new(),
                    peer: from,
                },
            );

            // Map the client's original DCID to our SCID to handle coalesced Initials.
            //odcid_to_scid.insert(dcid_owned.clone(), scid_owned.clone());
            tracing::debug!(
                "Mapping client ODCID {:?} to server SCID {:?}",
                dcid_owned,
                scid_owned
            );

            cid_key_opt = Some(scid_owned);
        }

        let Some(cid_key) = cid_key_opt else {
            // Shouldn't happen, but guard just in case.
            tracing::debug!("Could not determine connection for packet; skipping");
            continue;
        };

        tracing::debug!("Routing packet to connection {:?}", cid_key);

        // At this point we have a connection.
        let client = match clients.get_mut(&cid_key) {
            Some(c) => c,
            None => {
                tracing::debug!("Connection disappeared before processing; skipping packet");
                continue;
            }
        };

        // Update the peer address we should send back to on SCION.
        client.peer = from;

        // Receive the datagram into the connection.
        let recv_info = quiche::RecvInfo {
            to: dummy_local,
            from: dummy_peer,
        };

        match client.conn.recv(&mut data_vec[..], recv_info) {
            Ok(_) => {}
            Err(quiche::Error::Done) => {
                // No more data to read.
            }
            Err(e) => {
                tracing::warn!("conn.recv error: {e:?}");
                // Don't drop the connection yet; continue to drive send path.
            }
        }

        // Handle readable streams (HTTP/0.9 GET).
        {
            let readable: Vec<u64> = client.conn.readable().collect();
            for stream_id in readable {
                loop {
                    let mut buf = [0u8; 64 * 1024];
                    match client.conn.stream_recv(stream_id, &mut buf) {
                        Ok((read, _fin)) => {
                            tracing::info!(
                                "Server QUIC task received {} bytes on stream {}",
                                read,
                                stream_id
                            );
                            tracing::info!(
                                "Server QUIC task: Data: {}",
                                String::from_utf8_lossy(&buf[..read])
                            );
                            if read == 0 {
                                break;
                            }
                            handle_stream(client, stream_id, &buf[..read], ".");
                        }
                        Err(quiche::Error::Done) => break,
                        Err(e) => {
                            tracing::warn!("stream_recv error on {}: {e:?}", stream_id);
                            break;
                        }
                    }
                }
            }
        }

        // Handle writable streams (complete partial responses).
        {
            let writable: Vec<u64> = client.conn.writable().collect();
            for stream_id in writable {
                handle_writable(client, stream_id);
            }
        }

        // Send out pending QUIC packets.
        loop {
            match client.conn.send(&mut out_buf) {
                Ok((len, _send_info)) => {
                    let _ = out_tx
                        .send(OutboundUdp {
                            data: Bytes::copy_from_slice(&out_buf[..len]),
                            to: client.peer,
                        })
                        .await;
                }
                Err(quiche::Error::Done) => {
                    // Nothing left to send.
                    break;
                }
                Err(e) => {
                    tracing::warn!("conn.send error: {e:?}");
                    break;
                }
            }
        }

        // Drop closed connections and clean up mapping.
        if clients
            .get(&cid_key)
            .map(|c| c.conn.is_closed())
            .unwrap_or(false)
        {
            clients.remove(&cid_key);
            odcid_to_scid.retain(|_, v| v != &cid_key);
        }
    }
}

async fn client_loop(
    client_socket: scion_stack::scionstack::UdpScionSocket,
    destination: scion_proto::address::SocketAddr,
    stats: Stats,
) {
    use ring::rand::SecureRandom;

    // Configure quiche (match server settings).
    let mut qcfg = match quiche::Config::new(quiche::PROTOCOL_VERSION) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("quiche::Config creation failed: {e:?}");
            return;
        }
    };

    if let Err(e) = qcfg.set_application_protos(&[b"hq"]) {
        tracing::error!("failed to set ALPN: {e:?}");
        return;
    }

    qcfg.verify_peer(false);
    qcfg.set_max_idle_timeout(30_000);
    qcfg.set_initial_max_data(10_000_000);
    qcfg.set_initial_max_stream_data_bidi_local(1_000_000);
    qcfg.set_initial_max_stream_data_bidi_remote(1_000_000);
    qcfg.set_initial_max_streams_bidi(100);
    qcfg.set_initial_max_streams_uni(0);
    qcfg.set_disable_active_migration(true);

    // Match server payload caps.
    qcfg.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    qcfg.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);

    // Create a client-connection ID.
    let rng = ring::rand::SystemRandom::new();
    let mut scid_bytes = [0u8; 16];
    if let Err(e) = rng.fill(&mut scid_bytes) {
        tracing::error!("rng.fill failed: {e:?}");
        return;
    }
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);

    // Use stable dummy addresses for path metadata (same as server).
    let dummy_local: std::net::SocketAddr = "10.1.0.2:0".parse().unwrap();
    let dummy_peer: std::net::SocketAddr = "10.2.0.2:4430".parse().unwrap();

    let mut conn =
        match quiche::connect(Some("localhost"), &scid, dummy_local, dummy_peer, &mut qcfg) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("quiche::connect failed: {e:?}");
                return;
            }
        };

    let mut out_buf = [0u8; MAX_DATAGRAM_SIZE];
    let mut in_buf = vec![0u8; MAX_DATAGRAM_SIZE];

    // Kick off handshake packets.
    loop {
        match conn.send(&mut out_buf) {
            Ok((len, _send_info)) => {
                tracing::info!("Client: Sending {} bytes to {}", len, destination);
                if let Err(e) = client_socket.send_to(&out_buf[..len], destination).await {
                    tracing::error!("client send_to failed: {e:?}");
                    return;
                }
                stats
                    .client_tx_packets
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                stats
                    .client_tx_bytes
                    .fetch_add(len as u64, std::sync::atomic::Ordering::Relaxed);
            }
            Err(quiche::Error::Done) => {
                break;
            }
            Err(e) => {
                tracing::error!("conn.send (initial) failed: {e:?}");
                return;
            }
        }
    }

    let mut path_buffer = bytes::BytesMut::zeroed(1024);
    let mut sent_ping = false;

    tracing::info!("Client: QUIC handshake starting...");

    loop {
        // Drive timeouts periodically.
        let timeout = tokio::time::sleep(Duration::from_millis(1000));

        tokio::select! {
            biased;

            _ = timeout => {
                conn.on_timeout();
            }

            recv_res = client_socket.recv_from_with_path(&mut in_buf, &mut path_buffer) => {
                match recv_res {
                    Ok((read, sender_addr, _path)) => {
                        if read == 0 {
                            continue;
                        }
                        tracing::info!("Client: Received UDP packet from {}", sender_addr);

                        // Use the same dummy addresses as connect() to avoid migration checks.
                        let recv_info = quiche::RecvInfo {
                            to: dummy_local,
                            from: dummy_peer,
                        };

                        match conn.recv(&mut in_buf[..read], recv_info) {
                            Ok(_) => {
                                stats.client_rx_packets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                stats.client_rx_bytes.fetch_add(read as u64, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(quiche::Error::Done) => { /* nothing to read */ }
                            Err(e) => {
                                tracing::warn!("client conn.recv error: {e:?}");
                                // Keep going.
                            }
                        }

                        // Print any application data we got.
                        let readable: Vec<u64> = conn.readable().collect();
                        for stream_id in readable {
                            loop {
                                let mut app = [0u8; 64 * 1024];
                                match conn.stream_recv(stream_id, &mut app) {
                                    Ok((n, fin)) => {
                                        tracing::info!("Client received {} bytes on stream {} (fin={})", n, stream_id, fin);
                                        tracing::info!("Data: {}", String::from_utf8_lossy(&app[..n]));
                                        if fin { break; }
                                    }
                                    Err(quiche::Error::Done) => break,
                                    Err(e) => {
                                        tracing::warn!("client stream_recv error on {}: {e:?}", stream_id);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!("client recv_from_with_path failed: {e:?}");
                        // Continue serving; could be transient.
                    }
                }
            }
        }

        // Once established, send one ping only.
        if conn.is_established() {
            tracing::info!("Client: Sending ping!");
            let data = b"ping\n";
            match conn.stream_send(0, data, false) {
                Ok(_written) => {
                    tracing::info!("Client sent ping on stream 0");
                }
                Err(quiche::Error::Done) => { /* try later */ }
                Err(e) => {
                    tracing::warn!("client stream_send failed: {e:?}");
                }
            }
        }

        // Complete any partial sends from quiche.
        loop {
            match conn.send(&mut out_buf) {
                Ok((len, _send_info)) => {
                    if let Err(e) = client_socket.send_to(&out_buf[..len], destination).await {
                        tracing::error!("client send_to failed: {e:?}");
                        break;
                    }
                    stats
                        .client_tx_packets
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    stats
                        .client_tx_bytes
                        .fetch_add(len as u64, std::sync::atomic::Ordering::Relaxed);
                    tracing::info!("Client: Sent {} bytes to {}", len, destination);
                }
                Err(quiche::Error::Done) => break,
                Err(e) => {
                    tracing::warn!("client conn.send error: {e:?}");
                    break;
                }
            }
        }

        if conn.is_closed() {
            match conn.peer_error() {
                Some(err) => {
                    // ConnectionError exposes whether it was an application error.
                    tracing::info!(
                        "Client connection closed (app={} err={:?})",
                        err.is_app,
                        err
                    );
                }
                None => {
                    tracing::info!("Client connection closed (no error)");
                }
            }
            break;
        }
    }
}

/// Handles incoming HTTP/0.9 requests.
fn handle_stream(client: &mut Client, stream_id: u64, buf: &[u8], root: &str) {
    let conn = &mut client.conn;

    // Owned response bytes so we can keep them around if only partially written.
    let data = b"pong".to_vec();

    let written = match conn.stream_send(stream_id, &data, false) {
        Ok(v) => v,

        Err(quiche::Error::Done) => 0,

        Err(e) => {
            error!("{} stream send failed {:?}", conn.trace_id(), e);
            return;
        }
    };

    if written < data.len() {
        let response = PartialResponse {
            body: data,
            written,
        };
        client.partial_responses.insert(stream_id, response);
    }
}

/// Handles newly writable streams.
fn handle_writable(client: &mut Client, stream_id: u64) {
    let conn = &mut client.conn;

    debug!("{} stream {} is writable", conn.trace_id(), stream_id);

    if !client.partial_responses.contains_key(&stream_id) {
        return;
    }

    let resp = client.partial_responses.get_mut(&stream_id).unwrap();
    let body = &resp.body[resp.written..];

    let written = match conn.stream_send(stream_id, body, true) {
        Ok(v) => v,

        Err(quiche::Error::Done) => 0,

        Err(e) => {
            client.partial_responses.remove(&stream_id);

            error!("{} stream send failed {:?}", conn.trace_id(), e);
            return;
        }
    };

    resp.written += written;

    if resp.written == resp.body.len() {
        client.partial_responses.remove(&stream_id);
    }
}

fn epoch_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PingPong {
    timestamp_server: u64,
    timestamp_client: Option<u64>,
}
impl PingPong {
    const HEADER_LENGTH: usize = size_of::<u64>() * 2;
    const PACKET_SIZE: usize = Self::HEADER_LENGTH + MESSAGE_PADDING;

    fn to_slice(&self) -> [u8; Self::PACKET_SIZE] {
        let mut buffer = [0x77; Self::PACKET_SIZE];
        buffer[..8].copy_from_slice(&self.timestamp_server.to_le_bytes());
        buffer[8..16].copy_from_slice(&self.timestamp_client.unwrap_or(0).to_le_bytes());

        buffer
    }

    fn from_slice(bytes: &[u8]) -> Self {
        let timestamp_ping = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let timestamp_pong = u64::from_le_bytes(bytes[8..16].try_into().unwrap());

        Self {
            timestamp_server: timestamp_ping,
            timestamp_client: Some(timestamp_pong),
        }
    }
}

#[derive(Debug)]
struct StatsInner {
    pub server_tx_packets: AtomicU64,
    pub server_tx_bytes: AtomicU64,
    pub server_rx_packets: AtomicU64,
    pub server_rx_bytes: AtomicU64,

    pub client_tx_packets: AtomicU64,
    pub client_tx_bytes: AtomicU64,
    pub client_rx_packets: AtomicU64,
    pub client_rx_bytes: AtomicU64,

    pub client_latency_sum: AtomicU64,
    pub server_latency_sum: AtomicU64,

    pub start_time: Instant,
}

impl Default for StatsInner {
    fn default() -> Self {
        Self {
            server_tx_packets: Default::default(),
            server_tx_bytes: Default::default(),
            server_rx_packets: Default::default(),
            server_rx_bytes: Default::default(),

            client_tx_packets: Default::default(),
            client_tx_bytes: Default::default(),
            client_rx_packets: Default::default(),
            client_rx_bytes: Default::default(),

            client_latency_sum: Default::default(),
            server_latency_sum: Default::default(),

            start_time: Instant::now(),
        }
    }
}

#[derive(Clone, Debug, Default, Deref)]
#[deref(forward)]
struct Stats(Arc<StatsInner>);

impl Stats {
    fn print_stats(&self) {
        let server_tx_packets = self.server_tx_packets.swap(0, Ordering::Relaxed);
        let server_tx_bytes = self.server_tx_bytes.swap(0, Ordering::Relaxed);
        let client_tx_packets = self.client_tx_packets.swap(0, Ordering::Relaxed);
        let client_tx_bytes = self.client_tx_bytes.swap(0, Ordering::Relaxed);

        let server_rx_packets = self.server_rx_packets.swap(0, Ordering::Relaxed);
        let server_rx_bytes = self.server_rx_bytes.swap(0, Ordering::Relaxed);
        let client_rx_packets = self.client_rx_packets.swap(0, Ordering::Relaxed);
        let client_rx_bytes = self.client_rx_bytes.swap(0, Ordering::Relaxed);

        let client_latency_sum = self.client_latency_sum.swap(0, Ordering::Relaxed);
        let client_latency_avg = client_latency_sum / client_rx_packets.max(1);

        let server_latency_sum = self.server_latency_sum.swap(0, Ordering::Relaxed);
        let server_latency_avg = server_latency_sum / server_rx_packets.max(1);

        let elapsed = self.start_time.elapsed().as_secs();
        tracing::info!(
            "{:<3}s | SRV | TX: {:>6} {:>9} | RX: {:>6} {:>9} | Ø OWD {:>11}",
            elapsed,
            server_tx_packets,
            print_bytes(server_tx_bytes),
            server_rx_packets,
            print_bytes(server_rx_bytes),
            micros_to_string(server_latency_avg)
        );
        tracing::info!(
            "     | CLI | TX: {:>6} {:>9} | RX: {:>6} {:>9} | Ø OWD {:>11}",
            client_tx_packets,
            print_bytes(client_tx_bytes),
            client_rx_packets,
            print_bytes(client_rx_bytes),
            micros_to_string(client_latency_avg)
        );

        // TX: {packets} {bytes} || Ø BUF SOCK {} TUNNEL {}  || Ø AVG {latency}
        // RX: {packets} {bytes} || Ø BUF SOCK {} TUNNEL {}
    }
}

fn print_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.2} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn micros_to_string(micros: u64) -> String {
    if micros < 1_000 {
        format!("{micros} us")
    } else if micros < 1_000_000 {
        format!("{:.3} ms", micros as f64 / 1_000.0)
    } else {
        let secs = micros / 1_000_000;
        let rem_micros = micros % 1_000_000;
        format!("{secs}.{rem_micros:06} s")
    }
}

/// Defines a Network Topology to be simulated through Pocket SCION.
pub fn example_topology() -> anyhow::Result<ScionTopology> {
    let mut topo = ScionTopology::new();

    topo.add_as(ScionAs::new_core("1-1".parse()?))?
        .add_as(ScionAs::new("1-2".parse()?))?
        .add_as(ScionAs::new("1-3".parse()?))?
        .add_as(ScionAs::new("1-4".parse()?))?
        .add_as(ScionAs::new_core("1-11".parse()?))?
        .add_as(ScionAs::new("1-12".parse()?))?
        .add_as(ScionAs::new_core("1-21".parse()?))?
        .add_as(ScionAs::new_core("2-1".parse()?))?
        .add_as(ScionAs::new("2-2".parse()?))?
        .add_as(ScionAs::new("2-3".parse()?))?
        .add_as(ScionAs::new("2-4".parse()?))?;

    // Core links
    topo.add_link("1-1#5 core 1-11#6".parse()?)?
        .add_link("1-1#32 core 1-21#17".parse()?)?
        .add_link("1-11#15 core 1-21#22".parse()?)?
        .add_link("1-21#23 core 2-1#24".parse()?)?
        .add_link("1-11#23 core 2-1#1".parse()?)?;

    // Single digit as links
    topo.add_link("1-1#1 down_to 1-2#2".parse()?)?
        .add_link("1-2#3 down_to 1-3#4".parse()?)?
        .add_link("1-3#15 down_to 1-4#16".parse()?)?
        .add_link("1-2#17 down_to 1-4#18".parse()?)?;

    // Double digit as links
    topo.add_link("1-11#7 down_to 1-12#8".parse()?)?
        .add_link("1-12#9 down_to 1-3#10".parse()?)?
        .add_link("1-12#19 down_to 1-4#20".parse()?)?
        .add_link("1-12#12 down_to 1-2#11 ".parse()?)?;

    // ISD2 links
    topo.add_link("2-1#2 down_to 2-2#3".parse()?)?
        .add_link("2-2#4 down_to 2-3#5".parse()?)?
        .add_link("2-3#6 down_to 2-4#7".parse()?)?;

    Ok(topo)
}

/// Configuration
struct ExampleConfig {
    pocket_scion: PocketScionConfig,

    server: ServerConfig,
    client: ClientConfig,
}
impl ExampleConfig {
    /// Gets the named config for a SNAP
    fn get_snap_control_plane_host(&self, snap_name: &str) -> anyhow::Result<Url> {
        self.pocket_scion
            .scion_access_points
            .iter()
            .find(|snap| snap.name == snap_name)
            .map(|snap| addr_to_http_url(snap.listening_addr))
            .with_context(|| format!("snap: '{snap_name}' was not declared in the ExampleConfig"))
    }
}

struct PocketScionConfig {
    /// The SCION network topology being simulated
    topology: ScionTopology,
    /// SCION Network Access Points (SNAP) for the server and client
    scion_access_points: Vec<SnapConfig>,
}

struct ServerConfig {
    /// The port on the SCION Network Stack the server should bind to
    bind_port: u16,
    /// The name of the SNAP this server should use
    use_snap: String,
}

/// SCION Network Access Point (SNAP) configuration
struct SnapConfig {
    /// Example internal name of the SNAP
    name: String,
    /// Listening address for the SNAP's control plane
    listening_addr: SocketAddr,
    /// This SNAP's data planes
    data_planes: Vec<DataPlaneConfig>,
}

struct ClientConfig {
    /// The name of the SNAP this client should use
    use_snap: String,
}

struct DataPlaneConfig {
    isd_as: IsdAsn,
    /// The LAN address this data plane should listen on
    listening_addr: SocketAddr,
    /// The (virtual) IP addresses this data plane can assign to its clients
    address_range: Vec<IpNet>,
}
