#![forbid(unsafe_code)]

pub mod cipher;
pub mod client;
pub mod congestion;
pub mod error;
pub mod low_entropy;
pub mod metadata;
pub mod padding;
pub mod pattern;
pub mod replay;
pub mod rng;
pub mod server;
pub mod session;
pub mod socks_model;
pub mod underlay;
pub mod uot;

pub use client::{MieruClient, MieruClientConfig, MieruPortBinding};
pub use error::MieruError;
pub use pattern::{
    HandshakeMode, LowEntropyMode, LowEntropyPattern, MultiplexingLevel, NoncePattern, NonceType,
    PaddingPattern, TcpFragment, TrafficPattern, TransportProtocol,
};
pub use server::{MieruInboundRequest, MieruServer, MieruServerConfig, MieruServerListen, MieruUserConfig};
pub use uot::MieruUdpAssociateConn;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::low_entropy::{
        decode_low_entropy_payload, encode_low_entropy_payload_with_padding_bit,
        low_entropy_chunk_mask,
    };
    use sing::{CancelToken, PacketBuf, SocksHost, Socksaddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn test_low_entropy_golden_vector_and_rotations() {
        let src = [0x12u8, 0x34, 0x56, 0x78];
        let enc0 = encode_low_entropy_payload_with_padding_bit(
            &src,
            LowEntropyMode::Mode32,
            0x0f0f0f0f,
            0,
            0,
        )
        .expect("encode pad 0");
        assert_eq!(enc0, vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        let dec0 = decode_low_entropy_payload(&enc0, src.len(), LowEntropyMode::Mode32, 0x0f0f0f0f, 0)
            .expect("decode pad 0");
        assert_eq!(dec0, src);

        let enc1 = encode_low_entropy_payload_with_padding_bit(
            &src,
            LowEntropyMode::Mode32,
            0x0f0f0f0f,
            0,
            1,
        )
        .expect("encode pad 1");
        assert_eq!(enc1, vec![0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8]);
        let dec1 = decode_low_entropy_payload(&enc1, src.len(), LowEntropyMode::Mode32, 0x0f0f0f0f, 0)
            .expect("decode pad 1");
        assert_eq!(dec1, src);

        let init = 0x0f0f_0f0f_0f0f_0f0fu64;
        assert_eq!(low_entropy_chunk_mask(init, 4, 1).unwrap(), 0xf0f0_f0f0_f0f0_f0f0);
        assert_eq!(low_entropy_chunk_mask(init, 48, 1).unwrap(), 0x7878_7878_7878_7878);
        assert_eq!(low_entropy_chunk_mask(init, 48, 2).unwrap(), 0xc3c3_c3c3_c3c3_c3c3);
    }

    #[tokio::test]
    async fn test_mieru_tcp_low_entropy_no_wait_and_multiplexing_e2e() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let pattern = TrafficPattern {
            low_entropy: Some(LowEntropyPattern {
                mode: Some(LowEntropyMode::Mode48 as i32),
                mask_rotation: Some(48), // LEFT_3
            }),
            ..Default::default()
        };
        let encoded_tp = pattern.encode_base64();
        let decoded_tp = TrafficPattern::decode_base64(&encoded_tp).expect("decode base64 tp");

        let server = MieruServer::bind(MieruServerConfig {
            listens: vec![MieruServerListen {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                protocol: TransportProtocol::Stream,
            }],
            users: vec![MieruUserConfig {
                name: "alice@example.com".into(),
                password: Some("s3cr3t-pass".into()),
                hashed_password_hex: None,
                allow_private_ip: true,
                allow_loopback_ip: true,
            }],
            mtu: 1400,
            traffic_pattern: Some(decoded_tp.clone()),
            hint_mandatory: true,
        })
        .await
        .expect("bind mieru TCP server");
        server.spawn_direct_relay(None);
        let srv_port = server.tcp_local_addrs()[0].port();

        let client = MieruClient::new(MieruClientConfig {
            server_host: "127.0.0.1".into(),
            bindings: vec![MieruPortBinding::single(srv_port, TransportProtocol::Stream)],
            username: "alice@example.com".into(),
            password: "s3cr3t-pass".into(),
            mtu: 1400,
            multiplexing: MultiplexingLevel::High,
            handshake_mode: HandshakeMode::NoWait,
            traffic_pattern: Some(decoded_tp),
            dialer: None,
        })
        .expect("new mieru TCP client");

        let cancel = CancelToken::new();
        let target = Socksaddr::from_socket_addr(echo_addr);
        for round in 0..3 {
            let mut stream = client
                .dial_tcp_stream(&cancel, &target)
                .await
                .expect("dial mieru TCP");
            let msg = format!("mieru-tcp-low-entropy-round-{round}-payload-{}", "X".repeat(2048));
            stream.write_all(msg.as_bytes()).await.expect("write");
            let mut got = vec![0u8; msg.len()];
            stream.read_exact(&mut got).await.expect("read_exact");
            assert_eq!(got, msg.as_bytes());
        }

        client.close();
        server.close();
    }

    #[tokio::test]
    async fn test_mieru_udp_underlay_and_udp_associate_fqdn_e2e() {
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp echo");
        let udp_echo_addr = udp_echo.local_addr().expect("udp echo addr");
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let mut reply = b"ack:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = udp_echo.send_to(&reply, peer).await;
            }
        });

        let server = MieruServer::bind(MieruServerConfig {
            listens: vec![MieruServerListen {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                protocol: TransportProtocol::Packet,
            }],
            users: vec![MieruUserConfig {
                name: "bob".into(),
                password: Some("udp-secret".into()),
                hashed_password_hex: None,
                allow_private_ip: true,
                allow_loopback_ip: true,
            }],
            mtu: 1400,
            traffic_pattern: None,
            hint_mandatory: true,
        })
        .await
        .expect("bind mieru UDP server");
        server.spawn_direct_relay(None);
        let srv_port = server.udp_local_addrs()[0].port();

        let client = MieruClient::new(MieruClientConfig {
            server_host: "127.0.0.1".into(),
            bindings: vec![MieruPortBinding::single(srv_port, TransportProtocol::Packet)],
            username: "bob".into(),
            password: "udp-secret".into(),
            mtu: 1400,
            multiplexing: MultiplexingLevel::Middle,
            handshake_mode: HandshakeMode::Standard,
            traffic_pattern: None,
            dialer: None,
        })
        .expect("new mieru UDP client");

        let cancel = CancelToken::new();
        let target_fqdn = Socksaddr {
            host: SocksHost::Fqdn("localhost".into()),
            port: udp_echo_addr.port(),
        };
        let uot = client
            .dial_udp_associate(&cancel, &target_fqdn)
            .await
            .expect("dial udp associate over mieru UDP underlay");

        let payload = b"hello-udp-over-mieru-packet-arq";
        let pbuf = PacketBuf::from_vec(payload.to_vec());
        uot.write_packet(pbuf, &target_fqdn)
            .await
            .expect("write_packet");

        let mut rbuf = PacketBuf::with_size(2048);
        let _from = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            uot.read_packet(&mut rbuf),
        )
        .await
        .expect("timeout")
        .expect("read_packet");
        assert_eq!(rbuf.bytes(), b"ack:hello-udp-over-mieru-packet-arq");

        client.close();
        server.close();
    }

    #[test]
    fn test_packet_tx_timeout_backoff_and_karns_rtt() {
        use std::time::Duration;
        use crate::congestion::RttStats;
        use crate::session::{MAX_BACKOFF_DURATION, packet_tx_timeout};

        let rtt = RttStats::new(Duration::from_millis(1));
        rtt.update_rtt(Duration::from_millis(200));
        let want_base_rto = Duration::from_millis(200)
            + Duration::from_millis(100) * 4
            + Duration::from_millis(1);
        assert_eq!(rtt.rto(), want_base_rto);

        let base = Duration::from_millis(400);
        assert_eq!(packet_tx_timeout(base, 1), Duration::from_millis(400));
        assert_eq!(packet_tx_timeout(base, 2), Duration::from_millis(600));
        assert_eq!(packet_tx_timeout(base, 3), Duration::from_millis(900));
        assert_eq!(packet_tx_timeout(base, 4), Duration::from_millis(1350));
        assert_eq!(packet_tx_timeout(Duration::from_secs(2), 4), MAX_BACKOFF_DURATION);
        assert_eq!(packet_tx_timeout(Duration::from_secs(2), 200), MAX_BACKOFF_DURATION);
    }

    #[tokio::test]
    async fn test_packet_sequence_aware_and_quota_exhausted_remote_close() {
        use std::net::SocketAddr;
        use std::sync::Arc;
        use std::time::Duration;
        use crate::metadata::{DataAckStruct, Metadata, ProtocolType, Segment, SessionStruct, StatusCode};
        use crate::session::{Session, SessionStream, UnderlaySink};

        struct DummyPacketSink;

        #[async_trait::async_trait]
        impl UnderlaySink for DummyPacketSink {
            fn transport_protocol(&self) -> TransportProtocol {
                TransportProtocol::Packet
            }
            fn local_addr(&self) -> Option<SocketAddr> {
                None
            }
            fn remote_addr(&self) -> Option<SocketAddr> {
                Some("127.0.0.1:9000".parse().unwrap())
            }
            async fn write_segment(
                &self,
                _seg: &mut Segment,
                _remote_addr: Option<SocketAddr>,
            ) -> Result<(), MieruError> {
                Ok(())
            }
        }

        let make_data_seg = |seq: u32, payload: &[u8]| Segment {
            metadata: Metadata::DataAck(DataAckStruct {
                protocol: ProtocolType::DataServerToClient,
                low_entropy_mode: 0,
                timestamp: 0,
                session_id: 1,
                seq,
                un_ack_seq: 0,
                window_size: 64,
                fragment: 0,
                prefix_len: 0,
                payload_len: payload.len() as u16,
                suffix_len: 0,
                low_entropy_mask: 0,
                extracted_payload_len: 0,
                low_entropy_mask_rotation: 0,
            }),
            payload: payload.to_vec(),
            transport: TransportProtocol::Packet,
            ack_count: 0,
            tx_count: 0,
            tx_time_us: 0,
            tx_timeout: Duration::ZERO,
            block: None,
            auth_user: None,
            remote_addr: None,
        };

        // 1. Out-of-order close (seq=2 while seq=1 is missing) enters Pending, then resolves cleanly to EOF when seq=1 arrives
        let (sess, rx) = Session::new(1, true, 1400, TransportProtocol::Packet, None, None);
        sess.attach(Arc::new(DummyPacketSink), None, rx);
        assert!(sess.deliver_segment(make_data_seg(0, b"alpha")).await);
        let close_req = Segment {
            metadata: Metadata::Session(SessionStruct {
                protocol: ProtocolType::CloseSessionRequest,
                timestamp: 0,
                session_id: 1,
                seq: 2,
                status_code: StatusCode::Ok as u8,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: Vec::new(),
            transport: TransportProtocol::Packet,
            ack_count: 0,
            tx_count: 0,
            tx_time_us: 0,
            tx_timeout: Duration::ZERO,
            block: None,
            auth_user: None,
            remote_addr: None,
        };
        assert!(sess.deliver_segment(close_req).await);
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(sess.is_remote_close_pending());
        assert!(sess.deliver_segment(make_data_seg(1, b"beta")).await);
        let mut stream = SessionStream::new(sess);
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.expect("clean EOF after gap filled");
        assert_eq!(out, b"alphabeta");

        // 2. QuotaExhausted close finishes immediately with EOF even if earlier seqs were skipped
        let (sess_q, rx_q) = Session::new(2, true, 1400, TransportProtocol::Packet, None, None);
        sess_q.attach(Arc::new(DummyPacketSink), None, rx_q);
        assert!(sess_q.deliver_segment(make_data_seg(0, b"alpha")).await);
        let quota_close = Segment {
            metadata: Metadata::Session(SessionStruct {
                protocol: ProtocolType::CloseSessionRequest,
                timestamp: 0,
                session_id: 2,
                seq: 3,
                status_code: StatusCode::QuotaExhausted as u8,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: Vec::new(),
            transport: TransportProtocol::Packet,
            ack_count: 0,
            tx_count: 0,
            tx_time_us: 0,
            tx_timeout: Duration::ZERO,
            block: None,
            auth_user: None,
            remote_addr: None,
        };
        assert!(sess_q.deliver_segment(quota_close).await);
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!sess_q.is_remote_close_pending());
        let mut stream_q = SessionStream::new(sess_q);
        let mut out_q = Vec::new();
        stream_q.read_to_end(&mut out_q).await.expect("clean EOF on quota exhausted");
        assert_eq!(out_q, b"alpha");
    }
}
