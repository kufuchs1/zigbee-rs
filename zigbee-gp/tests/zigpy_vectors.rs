//! Byte-exact compatibility with zigpy (the Home Assistant ZHA GP sink).
//!
//! Vectors are produced by `tools/gp_vectors.py` from zigpy's own
//! serializers and an independent AES-CCM implementation.

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
#[path = "../src/test_assert.rs"]
mod test_assert;

/// The vectors.
#[cfg(test)]
#[path = "data/zigpy_vectors.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    #[cfg(feature = "proxy")]
    mod proxy {
        use super::LINK;
        use crate::vectors;
        use zigbee_crypto::SoftwareAesProvider;
        use zigbee_gp::{
            cluster::{client_cmd, server_cmd},
            frame::{parse, parse_mac},
            proxy::{BROADCAST_RX_ON_WHEN_IDLE, D_MIN_U_MS, DestAddr, GpdfOutcome, Proxy, ProxyConfig, TxFrame},
            types::{GpdId, cmd, derive_alias},
        };

        /// The command identifier and payload of a GP command transmission.
        pub(super) fn gp_command(frame: TxFrame) -> Option<(u8, Vec<u8>)> {
            match frame {
                TxFrame::GpCommand { command_id, payload } => Some((command_id, payload.to_vec())),
                TxFrame::DeviceAnnce { alias: _ } | _ => None,
            }
        }

        #[test]
        fn zha_paired_sensor_report_is_tunnelled_byte_exact() {
            let mut proxy: Proxy<4, 4> = Proxy::new(ProxyConfig::default());
            proxy.set_own_nwk(0x1234);
            let mut reply = None;
            assert_ok!(proxy.on_client_command(0x0000, client_cmd::PAIRING, vectors::PAIRING_ADD_L3, 0, &mut reply));
            assert!(reply.is_none());

            let mac = assert_ok!(parse_mac(vectors::GPDF_L3_TEMP_REPORT));
            let msdu = assert_some!(vectors::GPDF_L3_TEMP_REPORT.get(mac.payload_offset..));
            let frame = assert_ok!(parse(msdu, mac.seq, None));
            let mut aes = SoftwareAesProvider::new();
            assert_eq!(proxy.on_gpdf(&mut aes, &frame, LINK, 1000), GpdfOutcome::Notification);
            let tx = assert_some!(proxy.poll(1000 + D_MIN_U_MS));
            assert_eq!(tx.dest, DestAddr::Group(0x0B84));
            // Commissioned-groupcast alias: derived alias, MAC seq − 9
            // (GP 1.1.2 A.3.6.3.3.2).
            let (alias, seq) = assert_some!(tx.alias);
            assert_eq!(alias, derive_alias(&GpdId::SrcId(vectors::SRC_ID)));
            assert_eq!(seq, 0x11_u8.wrapping_sub(9));
            assert_eq!(
                gp_command(tx.frame),
                Some((server_cmd::NOTIFICATION, vectors::NOTIFICATION_COMM_GROUP_L3.to_vec()))
            );

            // Replay of the same frame is not forwarded again.
            assert!(matches!(proxy.on_gpdf(&mut aes, &frame, LINK, 1100), GpdfOutcome::Dropped(_)));
            assert!(proxy.poll(5000).is_none());
        }

        #[test]
        fn zha_commissioning_window_forwards_commissioning_byte_exact() {
            let mut proxy: Proxy<4, 4> = Proxy::new(ProxyConfig::default());
            proxy.set_own_nwk(0x1234);
            let mut reply = None;
            assert_ok!(proxy.on_client_command(
                0x0000,
                client_cmd::PROXY_COMMISSIONING_MODE,
                vectors::PCM_ENTER_180,
                0,
                &mut reply
            ));
            assert!(proxy.in_commissioning_mode());

            // Unprotected GPD Commissioning: NWK FC 0x0C (no extended FC).
            let mut msdu = vec![0x0C];
            msdu.extend_from_slice(&vectors::SRC_ID.to_le_bytes());
            msdu.push(cmd::COMMISSIONING);
            msdu.extend_from_slice(vectors::COMMISSIONING_SENSOR_L3);
            let frame = assert_ok!(parse(&msdu, 5, None));
            let mut aes = SoftwareAesProvider::new();
            assert_eq!(proxy.on_gpdf(&mut aes, &frame, LINK, 1000), GpdfOutcome::CommissioningNotification);
            let tx = assert_some!((1000..1200).find_map(|now_ms| proxy.poll(now_ms)));
            assert_eq!(tx.dest, DestAddr::Broadcast(BROADCAST_RX_ON_WHEN_IDLE));
            assert_eq!(
                gp_command(tx.frame),
                Some((server_cmd::COMMISSIONING_NOTIFICATION, vectors::COMMISSIONING_NOTIFICATION_PROXY_INFO.to_vec()))
            );

            assert_ok!(proxy.on_client_command(
                0x0000,
                client_cmd::PROXY_COMMISSIONING_MODE,
                vectors::PCM_EXIT,
                2000,
                &mut reply
            ));
            assert!(!proxy.in_commissioning_mode());
        }

        #[test]
        fn zha_remove_pairing_drops_entry() {
            let mut proxy: Proxy<4, 4> = Proxy::new(ProxyConfig::default());
            let mut reply = None;
            assert_ok!(proxy.on_client_command(0, client_cmd::PAIRING, vectors::PAIRING_ADD_L3, 0, &mut reply));
            assert_eq!(proxy.entries().len(), 1);
            assert_ok!(proxy.on_client_command(0, client_cmd::PAIRING, vectors::PAIRING_REMOVE, 10, &mut reply));
            assert_eq!(proxy.entries().len(), 0);
        }
    }

    /// The sink (combo) side against zigpy's own encodings: every frame the
    /// sink sends that zigpy also builds is byte-identical, and zigpy-built
    /// proxy frames are consumed.
    #[cfg(feature = "sink")]
    mod sink {
        use super::{LINK, encode, proxy::gp_command};
        use crate::vectors;
        use core::iter;
        use zigbee_crypto::SoftwareAesProvider;
        use zigbee_gp::{
            cluster::{CommissioningNotification, ProxyInfo, client_cmd, server_cmd},
            frame::{parse, parse_mac},
            proxy::TxFrame,
            sink::{ServerCommand, Sink, SinkConfig, SinkEvent, SinkOutcome, exit_mode_attr, zcl_status},
            types::{CommunicationMode, GpdId, KeyType, SecurityLevel, cmd},
        };

        /// Configured like ZHA: commissioned groupcast to 0x0B84, window
        /// 180 s, exit on window or explicit exit.
        fn zha_like_sink() -> Sink<4, 4> {
            let mut sink = Sink::new(SinkConfig {
                commissioned_group: Some(0x0B84),
                commissioning_window_s: 180,
                communication_mode: CommunicationMode::CommissionedGroupcast,
                endpoint: Some(1),
                exit_mode: exit_mode_attr::ON_WINDOW_EXPIRATION | exit_mode_attr::ON_PROXY_COMMISSIONING_MODE_EXIT,
                ..SinkConfig::default()
            });
            sink.set_own_address(0x0000, [0x11; 8], 0x1A62);
            sink.set_operational_channel(25);
            sink
        }

        /// A GP command from the proxy 0x1234 as zigpy sends it.
        const fn from_proxy(command_id: u8, payload: &[u8]) -> ServerCommand<'_> {
            ServerCommand { command_id, payload, src_nwk: 0x1234, tsn: 0x42, unicast: false }
        }

        #[test]
        fn sink_commissioning_frames_match_zigpy() {
            let mut aes = SoftwareAesProvider::new();
            let mut sink = zha_like_sink();
            assert_ok!(sink.enter_commissioning(0, true));
            let enter = assert_some!(sink.poll(0)).tx;
            assert_eq!(
                gp_command(enter.frame),
                Some((client_cmd::PROXY_COMMISSIONING_MODE, vectors::PCM_ENTER_180.to_vec()))
            );

            // zigpy's Commissioning Notification of the sensor (proxy 0x1234).
            assert_eq!(
                sink.on_server_command(
                    &mut aes,
                    &from_proxy(server_cmd::COMMISSIONING_NOTIFICATION, vectors::COMMISSIONING_NOTIFICATION_PROXY_INFO),
                    10
                ),
                Ok((zcl_status::SUCCESS, Some(SinkOutcome::Commissioned)))
            );
            let pairing = assert_some!(sink.poll(10)).tx;
            assert_eq!(gp_command(pairing.frame), Some((client_cmd::PAIRING, vectors::PAIRING_ADD_L3.to_vec())));
            assert!(matches!(assert_some!(sink.poll(10)).tx.frame, TxFrame::DeviceAnnce { alias: _ }));

            // zigpy-encoded Notifications from the proxy, then the GPDF heard
            // directly.
            assert_eq!(
                sink.on_server_command(
                    &mut aes,
                    &from_proxy(server_cmd::NOTIFICATION, vectors::NOTIFICATION_COMM_GROUP_L3),
                    20
                ),
                Ok((zcl_status::SUCCESS, Some(SinkOutcome::PassedThrough)))
            );
            assert!(iter::from_fn(|| sink.take_event()).any(|event| matches!(event, SinkEvent::GpdCommand {
                command_id: cmd::ATTRIBUTE_REPORTING,
                device_id:  _,
                gpd_id:     _,
                payload:    _,
            })));
            assert_eq!(
                sink.on_server_command(
                    &mut aes,
                    &from_proxy(server_cmd::NOTIFICATION, vectors::NOTIFICATION_RX_AFTER_TX_PROXY_INFO),
                    30
                ),
                Ok((zcl_status::SUCCESS, Some(SinkOutcome::Translated)))
            );
            assert_eq!(assert_some!(sink.take_command()).translation.command_id, 0x02);
            let mac = assert_ok!(parse_mac(vectors::GPDF_L3_TOGGLE));
            let frame =
                assert_ok!(parse(assert_some!(vectors::GPDF_L3_TOGGLE.get(mac.payload_offset..)), mac.seq, None));
            assert_eq!(sink.on_gpdf(&mut aes, &frame, 40), SinkOutcome::Translated);
            assert_eq!(sink.entries().first().map(|entry| entry.frame_counter), Some(0x13));

            sink.exit_commissioning();
            let exit = assert_some!(sink.poll(50)).tx;
            assert_eq!(
                gp_command(exit.frame),
                Some((client_cmd::PROXY_COMMISSIONING_MODE, vectors::PCM_EXIT.to_vec()))
            );
        }

        #[test]
        fn sink_commissioning_reply_matches_zigpy() {
            let mut aes = SoftwareAesProvider::new();
            let mut sink = zha_like_sink();
            assert_ok!(sink.enter_commissioning(0, false));
            let notification = CommissioningNotification {
                bidirectional_cap: true,
                command_id:        cmd::COMMISSIONING,
                frame_counter:     5,
                gpd_id:            GpdId::SrcId(vectors::SRC_ID),
                key_type:          KeyType::NoKey,
                payload:           Some(vectors::COMMISSIONING_SENSOR_L3),
                proxy_info:        ProxyInfo::Link { gpp_short: 0x1234, link: LINK },
                rx_after_tx:       true,
                security_failed:   None,
                security_level:    SecurityLevel::None,
            };
            let payload = assert_some!(encode::<96, _>(|out| notification.encode(out)));
            assert_eq!(
                sink.on_server_command(&mut aes, &from_proxy(server_cmd::COMMISSIONING_NOTIFICATION, &payload), 10),
                Ok((zcl_status::SUCCESS, Some(SinkOutcome::CommissioningReplySent)))
            );
            let tx = assert_some!(sink.poll(10)).tx;
            assert_eq!(
                gp_command(tx.frame),
                Some((client_cmd::RESPONSE, vectors::RESPONSE_COMMISSIONING_REPLY.to_vec()))
            );
        }
    }

    use crate::vectors;
    use zigbee_crypto::SoftwareAesProvider;
    use zigbee_gp::{
        cluster::{
            CommissioningNotification,
            GppGpdLink,
            Notification,
            Pairing,
            PairingSink,
            ProxyCommissioningMode,
            ProxyInfo,
            Response,
            exit_mode,
        },
        commissioning::{
            ApplicationInfo,
            AttributeReport,
            CommissioningPayload,
            CommissioningReply,
            CommissioningSecurity,
            MultiClusterReport,
            channel_configuration,
            channel_request,
            encode_channel_configuration,
        },
        frame::{FrameType, GpdfParams, parse, parse_mac},
        security::{self, DEFAULT_TC_LINK_KEY, Direction, WrappedKey},
        types::{CommunicationMode, GpdId, KeyType, SecurityLevel, cmd},
    };

    const GPD_KEY: [u8; 16] =
        [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF];
    /// RSSI 40, link quality 3.
    const LINK: GppGpdLink = GppGpdLink(0xE8);

    /// The Commissioning payload of the zigpy test sensor.
    fn sensor_commissioning() -> Option<CommissioningPayload> {
        let (key, mic_bytes) = vectors::COMMISSIONING_WRAPPED_KEY.split_first_chunk::<16>()?;
        let mic = u32::from_le_bytes(*mic_bytes.first_chunk::<4>()?);
        Some(CommissioningPayload {
            app_info:               Some(ApplicationInfo {
                manufacturer_id: Some(0x6D6B),
                model_id: Some(0xF300),
                ..ApplicationInfo::default()
            }),
            device_id:              0xFE,
            fixed_location:         true,
            mac_seq_num_capability: true,
            pan_id_request:         false,
            rx_on_capability:       false,
            security:               Some(CommissioningSecurity {
                key:              Some((*key, Some(mic))),
                key_type:         KeyType::IndividualKey,
                level:            SecurityLevel::Encrypted,
                outgoing_counter: Some(16),
            }),
            security_key_request:   false,
        })
    }

    /// What `write` writes into an `N`-byte buffer, `None` when it fails.
    fn encode<const N: usize, F>(write: F) -> Option<Vec<u8>>
    where
        F: FnOnce(&mut [u8]) -> zigbee_gp::Result<usize>,
    {
        let mut buf = [0_u8; N];
        let len = write(&mut buf).ok()?;
        buf.get(..len).map(<[u8]>::to_vec)
    }

    /// The parameters of the zigpy test sensor's level-3 GPDFs with
    /// `frame_counter`.
    const fn sensor_gpdf(frame_counter: u32, rx_after_tx: bool, to_gpd: bool) -> GpdfParams {
        GpdfParams {
            auto_commissioning: false,
            frame_counter,
            frame_type: FrameType::Data,
            individual_key: true,
            rx_after_tx,
            security_level: SecurityLevel::Encrypted,
            src_id: Some(vectors::SRC_ID),
            to_gpd,
        }
    }

    /// The level-3 GPDF of the zigpy test sensor with `command_id` and
    /// `payload`, MAC sequence number and frame counter `counter`.
    fn sensor_frame(params: &GpdfParams, mac_seq: u8, command_id: u8, payload: &[u8]) -> Option<Vec<u8>> {
        encode::<127, _>(|out| {
            security::build_gpdf(
                &mut SoftwareAesProvider::new(),
                Some(&GPD_KEY),
                params,
                mac_seq,
                command_id,
                payload,
                out,
            )
        })
    }

    #[test]
    fn attribute_reports_match_zigpy() {
        let mut buf = [0_u8; 32];
        let temperature_len =
            assert_ok!(assert_ok!(AttributeReport::new(&mut buf, 0x0402)).int16(0x0000, 2150)).finish();
        assert_eq!(buf.get(..temperature_len), Some(vectors::ATTR_REPORT_TEMP));
        let humidity_len =
            assert_ok!(assert_ok!(AttributeReport::new_manufacturer(&mut buf, 0x6D6B, 0x0405)).uint16(0x0000, 4875))
                .finish();
        assert_eq!(buf.get(..humidity_len), Some(vectors::MFR_ATTR_REPORT_HUMIDITY));
    }

    #[test]
    fn multi_cluster_report_matches_zigpy() {
        let mut buf = [0_u8; 32];
        let temperature = assert_ok!(MultiClusterReport::new(&mut buf).int16(0x0402, 0x0000, -125));
        let humidity = assert_ok!(temperature.uint16(0x0405, 0x0000, 4875));
        let len = assert_ok!(humidity.uint8(0x0001, 0x0020, 30)).finish();
        assert_eq!(buf.get(..len), Some(vectors::MULTI_CLUSTER_REPORT_TEMP_HUM_BATT));
    }

    #[test]
    fn switch_commissioning_payload_matches_zigpy() {
        let mut payload = assert_some!(sensor_commissioning());
        payload.device_id = 0x02;
        let mut commands = heapless::Vec::new();
        assert_ok!(commands.extend_from_slice(&[cmd::OFF, cmd::ON, cmd::TOGGLE]));
        payload.app_info = Some(ApplicationInfo {
            gpd_commands: Some(commands),
            manufacturer_id: Some(0x6D6B),
            model_id: Some(0xF400),
            ..ApplicationInfo::default()
        });
        assert_eq!(encode::<64, _>(|out| payload.encode(out)).as_deref(), Some(vectors::COMMISSIONING_SWITCH_L3));
        assert_eq!(CommissioningPayload::decode(vectors::COMMISSIONING_SWITCH_L3), Ok(payload));
    }

    #[test]
    fn commissioning_payload_matches_zigpy() {
        let payload = assert_some!(sensor_commissioning());
        assert_eq!(encode::<64, _>(|out| payload.encode(out)).as_deref(), Some(vectors::COMMISSIONING_SENSOR_L3));
        assert_eq!(CommissioningPayload::decode(vectors::COMMISSIONING_SENSOR_L3), Ok(payload));
    }

    #[test]
    fn tclk_wrapped_key_matches_zigpy_crypto() {
        let mut aes = SoftwareAesProvider::new();
        let gpd = GpdId::SrcId(vectors::SRC_ID);
        let wrapped =
            assert_ok!(security::wrap_key(&mut aes, &DEFAULT_TC_LINK_KEY, &gpd, Direction::FromGpd, 0, &GPD_KEY));
        let (key, mic) = assert_some!(vectors::COMMISSIONING_WRAPPED_KEY.split_first_chunk::<16>());
        assert_eq!(&wrapped.key, key);
        assert_eq!(wrapped.mic.as_slice(), mic);
        let unwrapped = assert_ok!(security::unwrap_key(
            &mut aes,
            &DEFAULT_TC_LINK_KEY,
            &gpd,
            Direction::FromGpd,
            0,
            &WrappedKey::new(wrapped.key, wrapped.mic),
        ));
        assert_eq!(unwrapped, GPD_KEY);
    }

    #[test]
    fn commissioning_reply_and_channel_payloads_match_zigpy() {
        let reply = assert_ok!(CommissioningReply::decode(vectors::COMMISSIONING_REPLY_ZIGPY));
        assert_eq!(reply.pan_id, None);
        assert_eq!(reply.key, None);
        assert_eq!(reply.security_level, SecurityLevel::Encrypted);
        assert_eq!(reply.key_type, KeyType::IndividualKey);
        assert_eq!(encode::<8, _>(|out| reply.encode(out)).as_deref(), Some(vectors::COMMISSIONING_REPLY_ZIGPY));

        assert_eq!(channel_request(15, 20).ok(), vectors::CHANNEL_REQUEST_15_20.first().copied());
        let configuration = assert_some!(vectors::CHANNEL_CONFIGURATION_25.first().copied());
        assert_eq!(encode_channel_configuration(25, true), Ok(configuration));
        assert_eq!(channel_configuration(configuration), (25, true));
    }

    #[test]
    fn notifications_match_zigpy() {
        let report = Notification {
            also_commissioned_group: true,
            also_derived_group:      false,
            also_unicast:            false,
            bidirectional_cap:       false,
            command_id:              cmd::ATTRIBUTE_REPORTING,
            frame_counter:           0x11,
            gpd_id:                  GpdId::SrcId(vectors::SRC_ID),
            key_type:                KeyType::IndividualKey,
            payload:                 Some(vectors::ATTR_REPORT_TEMP),
            proxy_info:              ProxyInfo::None,
            rx_after_tx:             false,
            security_level:          SecurityLevel::Encrypted,
            tx_queue_full:           false,
        };
        assert_eq!(encode::<64, _>(|out| report.encode(out)).as_deref(), Some(vectors::NOTIFICATION_COMM_GROUP_L3));
        assert_eq!(Notification::decode(vectors::NOTIFICATION_COMM_GROUP_L3), Ok(report));

        let toggle = Notification {
            bidirectional_cap: true,
            command_id: cmd::TOGGLE,
            frame_counter: 0x12,
            payload: Some(&[]),
            proxy_info: ProxyInfo::Link { gpp_short: 0x1234, link: LINK },
            rx_after_tx: true,
            ..report
        };
        assert_eq!(
            encode::<64, _>(|out| toggle.encode(out)).as_deref(),
            Some(vectors::NOTIFICATION_RX_AFTER_TX_PROXY_INFO)
        );
        assert_eq!(Notification::decode(vectors::NOTIFICATION_RX_AFTER_TX_PROXY_INFO), Ok(toggle));
    }

    #[test]
    fn commissioning_notifications_match_zigpy() {
        let clear = CommissioningNotification {
            bidirectional_cap: false,
            command_id:        cmd::COMMISSIONING,
            frame_counter:     5,
            gpd_id:            GpdId::SrcId(vectors::SRC_ID),
            key_type:          KeyType::NoKey,
            payload:           Some(vectors::COMMISSIONING_SENSOR_L3),
            proxy_info:        ProxyInfo::Link { gpp_short: 0x1234, link: LINK },
            rx_after_tx:       false,
            security_failed:   None,
            security_level:    SecurityLevel::None,
        };
        assert_eq!(
            encode::<96, _>(|out| clear.encode(out)).as_deref(),
            Some(vectors::COMMISSIONING_NOTIFICATION_PROXY_INFO)
        );
        assert_eq!(CommissioningNotification::decode(vectors::COMMISSIONING_NOTIFICATION_PROXY_INFO), Ok(clear));

        let failed = CommissioningNotification {
            command_id: 0x5A,
            frame_counter: 0x20,
            key_type: KeyType::IndividualKey,
            payload: Some(&[0x01, 0x02]),
            proxy_info: ProxyInfo::Link { gpp_short: 0x1234, link: GppGpdLink(0x4A) },
            security_failed: Some(0xA1B2_C3D4),
            security_level: SecurityLevel::Encrypted,
            ..clear
        };
        assert_eq!(
            encode::<64, _>(|out| failed.encode(out)).as_deref(),
            Some(vectors::COMMISSIONING_NOTIFICATION_SECURITY_FAILED)
        );
        assert_eq!(CommissioningNotification::decode(vectors::COMMISSIONING_NOTIFICATION_SECURITY_FAILED), Ok(failed));
    }

    #[test]
    fn zigpy_proxy_commissioning_mode_decodes() {
        let enter = assert_ok!(ProxyCommissioningMode::decode(vectors::PCM_ENTER_180));
        assert!(enter.enter);
        assert_eq!(enter.exit_mode, exit_mode::ON_EXPLICIT_EXIT);
        assert_eq!(enter.window_s, Some(180));
        assert_eq!(enter.channel, None);
        assert!(!enter.unicast);
        assert_eq!(encode::<8, _>(|out| enter.encode(out)).as_deref(), Some(vectors::PCM_ENTER_180));

        let exit = assert_ok!(ProxyCommissioningMode::decode(vectors::PCM_EXIT));
        assert!(!exit.enter);
        assert_eq!(exit.window_s, None);
        assert_eq!(encode::<8, _>(|out| exit.encode(out)).as_deref(), Some(vectors::PCM_EXIT));
    }

    #[test]
    fn zigpy_pairings_decode() {
        let add = assert_ok!(Pairing::decode(vectors::PAIRING_ADD_L3));
        assert_eq!(add.gpd_id, GpdId::SrcId(vectors::SRC_ID));
        assert!(add.add_sink && !add.remove_gpd);
        assert_eq!(add.communication_mode, CommunicationMode::CommissionedGroupcast);
        assert!(add.gpd_fixed && add.mac_seq_cap);
        assert_eq!(add.security_level, SecurityLevel::Encrypted);
        assert_eq!(add.key_type, KeyType::IndividualKey);
        assert_eq!(add.sink, PairingSink::Group(0x0B84));
        assert_eq!(add.device_id, Some(0xFE));
        assert_eq!(add.frame_counter, Some(16));
        assert_eq!(add.key, Some(GPD_KEY));
        assert_eq!(add.assigned_alias, None);
        assert_eq!(add.groupcast_radius, None);
        assert_eq!(encode::<64, _>(|out| add.encode(out)).as_deref(), Some(vectors::PAIRING_ADD_L3));

        let remove = assert_ok!(Pairing::decode(vectors::PAIRING_REMOVE));
        assert!(!remove.add_sink && remove.remove_gpd);
        assert_eq!(remove.sink, PairingSink::None);
        assert_eq!(remove.device_id, None);
        assert_eq!(remove.key, None);
        assert_eq!(encode::<64, _>(|out| remove.encode(out)).as_deref(), Some(vectors::PAIRING_REMOVE));
    }

    #[test]
    fn zigpy_responses_decode() {
        let channel = assert_ok!(Response::decode(vectors::RESPONSE_CHANNEL_CONFIGURATION));
        assert_eq!(channel.gpd_id, GpdId::SrcId(0));
        assert_eq!(channel.temp_master_short, 0x1234);
        assert_eq!(channel.tx_channel(), 15);
        assert_eq!(channel.command_id, cmd::CHANNEL_CONFIGURATION);
        assert_eq!(channel.payload, vectors::CHANNEL_CONFIGURATION_25);
        assert_eq!(
            encode::<32, _>(|out| channel.encode(out)).as_deref(),
            Some(vectors::RESPONSE_CHANNEL_CONFIGURATION)
        );

        let reply = assert_ok!(Response::decode(vectors::RESPONSE_COMMISSIONING_REPLY));
        assert_eq!(reply.gpd_id, GpdId::SrcId(vectors::SRC_ID));
        assert_eq!(reply.tx_channel(), 25);
        assert_eq!(reply.command_id, cmd::COMMISSIONING_REPLY);
        assert_eq!(reply.payload, vectors::COMMISSIONING_REPLY_ZIGPY);
        assert_eq!(encode::<32, _>(|out| reply.encode(out)).as_deref(), Some(vectors::RESPONSE_COMMISSIONING_REPLY));
    }

    #[test]
    fn independent_l3_gpdf_decrypts() {
        let mac = assert_ok!(parse_mac(vectors::GPDF_L3_TEMP_REPORT));
        let msdu = assert_some!(vectors::GPDF_L3_TEMP_REPORT.get(mac.payload_offset..));
        let frame = assert_ok!(parse(msdu, mac.seq, mac.src_ieee));
        assert_eq!(frame.header.gpd_id, Some(GpdId::SrcId(vectors::SRC_ID)));
        assert_eq!(frame.header.frame_counter, 0x11);
        assert!(frame.header.individual_key);
        let mut aes = SoftwareAesProvider::new();
        let clear = assert_ok!(security::open(&mut aes, &GPD_KEY, &frame, Direction::FromGpd));
        assert_eq!(clear.split_first(), Some((&cmd::ATTRIBUTE_REPORTING, vectors::ATTR_REPORT_TEMP)));
    }

    /// The GPD-side frames of the zigpy test sensor (reports, Toggle with
    /// and without `RxAfterTx`) and the `TempMaster`'s Commissioning Reply
    /// to it are built byte-exact by [`security::build_gpdf`].
    #[test]
    fn built_level3_gpdfs_match_independent_vectors() {
        let report = sensor_gpdf(0x11, false, false);
        let temperature = sensor_frame(&report, 0x11, cmd::ATTRIBUTE_REPORTING, vectors::ATTR_REPORT_TEMP);
        assert_eq!(temperature.as_deref(), Some(vectors::GPDF_L3_TEMP_REPORT));
        let multi = sensor_gpdf(0x12, false, false);
        let multi_report =
            sensor_frame(&multi, 0x12, cmd::MULTI_CLUSTER_REPORTING, vectors::MULTI_CLUSTER_REPORT_TEMP_HUM_BATT);
        assert_eq!(multi_report.as_deref(), Some(vectors::GPDF_L3_MULTI_REPORT));
        let toggle = sensor_gpdf(0x13, false, false);
        assert_eq!(sensor_frame(&toggle, 0x13, cmd::TOGGLE, &[]).as_deref(), Some(vectors::GPDF_L3_TOGGLE));
        let toggle_rx = sensor_gpdf(0x14, true, false);
        assert_eq!(
            sensor_frame(&toggle_rx, 0x14, cmd::TOGGLE, &[]).as_deref(),
            Some(vectors::GPDF_L3_TOGGLE_RX_AFTER_TX)
        );

        // The reply to the rxAfterTx Toggle carries the trigger's frame
        // counter (A.1.5.2.2).
        let reply = sensor_gpdf(0x14, false, true);
        let downlink =
            assert_some!(sensor_frame(&reply, 0x77, cmd::COMMISSIONING_REPLY, vectors::COMMISSIONING_REPLY_ZIGPY));
        let (mac_header, nwk) = assert_some!(downlink.split_first_chunk::<7>());
        assert_eq!(mac_header, &[0x01, 0x08, 0x77, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(nwk, vectors::DOWNLINK_L3_COMMISSIONING_REPLY_NWK);
    }
}
