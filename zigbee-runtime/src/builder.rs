//! Device builder — fluent API for configuring a Zigbee device.

#[cfg(any(feature = "router", test))]
use crate::role::{RelayRouter, Router};
use crate::{
    EndpointConfig,
    EndpointIdentifyCluster,
    MAX_CLUSTERS_PER_ENDPOINT,
    MAX_ENDPOINTS,
    RuntimeScratch,
    ZigbeeDevice,
    binding_persistence::BindingPersistence,
    power::{PowerManager, PowerMode},
    remote_reporting::RemoteReportingState,
    role::{DeviceRole, EndDevice, RoleState as _},
};
use core::{
    marker::PhantomData,
    mem::{MaybeUninit, offset_of},
};
use heapless::Vec;
use zigbee_aps::ApsLayer;
use zigbee_bdb::BdbLayer;
use zigbee_mac::MacDriver;
#[cfg(any(feature = "router", test))]
use zigbee_mac::ParentMacDriver;
use zigbee_nwk::{DeviceType, NwkLayer, routing::ConcentratorType};
use zigbee_types::ChannelMask;
use zigbee_zcl::{
    ClusterId,
    DeviceId,
    clusters::{
        basic::{BasicCluster, PowerSource},
        identify::IdentifyCluster,
    },
    foundation::reporting::ReportingEngine,
};
use zigbee_zdo::{
    ZdoLayer,
    descriptors::{LogicalType, NodeDescriptor, PowerDescriptor, STACK_COMPLIANCE_REVISION, SimpleDescriptor},
};

/// The single source of truth for every [`ZigbeeDevice`] field except `bdb`.
///
/// Both the by-value builder (`assemble`) and the in-place builder
/// (`assemble_into`) expand this list, so the two construction paths cannot
/// diverge: the by-value path is a struct literal (the compiler rejects a
/// missing field), and the in-place path writes each listed field through
/// its address and carries an exhaustive destructuring guard so a field
/// added to `ZigbeeDevice` but not to this list is a compile error instead of
/// uninitialized memory.
macro_rules! zigbee_device_fields {
    (
        $emit:ident!($($ctx:tt)*);
        endpoints: $endpoints:expr,
        power_mode: $power_mode:expr,
        automatic_polling: $automatic_polling:expr,
        basic_cluster: $basic_cluster:expr,
        identify_clusters: $identify_clusters:expr,
        channel_mask: $channel_mask:expr,
        role: $role:ty $(,)?
    ) => {
        $emit!($($ctx)*;
            endpoints: $endpoints,
            reporting: ReportingEngine::new(),
            remote_reporting: RemoteReportingState::new(),
            power: PowerManager::new($power_mode),
            power_now_ms: 0,
            automatic_polling: $automatic_polling,
            pending_action: None,
            #[cfg(feature = "router")]
            pending_security_indication: None,
            #[cfg(feature = "router")]
            fragmented_send_confirm: None,
            defer_aps_ack: false,
            report_aps_ack: false,
            trust_center_removal_pending: false,
            deferred_mgmt_leave: None,
            binding_persistence: BindingPersistence::default(),
            zcl_seq: 0,
            basic_cluster: $basic_cluster,
            identify_clusters: $identify_clusters,
            channel_mask: $channel_mask,
            pending_responses: Vec::new(),
            scratch: RuntimeScratch::new(),
            state_dirty: false,
            persisted_aps_table_fingerprint: 0,
            aps_tables_persisted: false,
            secure_rejoin_retry_at: None,
            role_state: <$role as DeviceRole>::State::new(),
            _role: PhantomData,
        )
    };
}

/// Emit a complete `ZigbeeDevice` struct literal.
macro_rules! emit_device_literal {
    ($bdb:expr; $($(#[$attr:meta])* $field:ident: $value:expr,)*) => {
        ZigbeeDevice {
            bdb: $bdb,
            #[cfg(feature = "green-power")]
            green_power: crate::green_power::GreenPowerState::new(),
            $($(#[$attr])* $field: $value,)*
        }
    };
}

/// Write every listed field into the `ZigbeeDevice<M, R>` storage at
/// `$device`, a `*mut ZigbeeDevice<M, R>` that is valid for writes and
/// properly aligned and whose `bdb` field has already been initialized.
macro_rules! emit_device_writes {
    ($device:ident; $($(#[$attr:meta])* $field:ident: $value:expr,)*) => {{
        /// Exhaustiveness guard: no `..` rest pattern, so a `ZigbeeDevice`
        /// field that the list does not write fails to compile.
        fn _every_field_is_written<M, R>(device: ZigbeeDevice<M, R>)
        where
            M: MacDriver,
            R: DeviceRole,
        {
            let ZigbeeDevice {
                bdb: _,
                #[cfg(feature = "green-power")]
                green_power: _,
                $($(#[$attr])* $field: _,)*
            } = device;
        }

        $(
            $(#[$attr])*
            {
                let field = field_ptr(
                    $device,
                    offset_of!(ZigbeeDevice<M, R>, $field),
                    |stored: &ZigbeeDevice<M, R>| &stored.$field,
                );
                // SAFETY: `$device` is valid, aligned storage for the device
                // (the macro's contract), so `field` is valid and aligned for
                // a write of the field's type.
                unsafe { field.write($value) }
            }
        )*
        // Out of line, so its temporary stays off the builder's frame.
        #[cfg(feature = "green-power")]
        {
            let green_power = field_ptr(
                $device,
                offset_of!(ZigbeeDevice<M, R>, green_power),
                |stored: &ZigbeeDevice<M, R>| &stored.green_power,
            );
            // SAFETY: as above, for the Green Power state.
            unsafe { crate::green_power::GreenPowerState::write_into(green_power) }
        }
    }};
}

/// A device could not be built because the requested logical role and the
/// configured [`DeviceType`] disagree.
///
/// This makes an otherwise silent misconfiguration explicit: e.g. asking for an
/// end-device build ([`build`](DeviceBuilder::build)) while
/// [`device_type`](DeviceBuilder::device_type) is set to
/// [`DeviceType::Router`], or a relay build while it is set to
/// [`DeviceType::Coordinator`]. The ergonomic `build*` methods panic on this;
/// the `try_build*` methods return it so a caller can handle it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildError {
    /// The role does not accept the configured [`DeviceType`].
    ///
    /// - end-device roles accept only [`DeviceType::EndDevice`],
    /// - a relay router accepts only [`DeviceType::Router`],
    /// - a router/parent accepts [`DeviceType::Router`] or
    ///   [`DeviceType::Coordinator`].
    RoleRejectsDeviceType {
        /// The name of the logical role ([`DeviceRole::NAME`]).
        role:        &'static str,
        /// The device type that was configured.
        device_type: DeviceType,
    },
}

/// Fluent builder for creating a `ZigbeeDevice`.
#[expect(
    clippy::module_name_repetitions,
    reason = "the device templates and the crate root name `builder::DeviceBuilder`; the rename belongs to the \
              integration step"
)]
pub struct DeviceBuilder<M: MacDriver> {
    /// The Basic-cluster application version.
    application_version: u8,
    /// Whether `tick()` polls the parent automatically.
    automatic_polling:   bool,
    /// The channels to scan.
    channel_mask:        ChannelMask,
    /// Concentrator type, discovery interval (seconds) and radius, when
    /// concentrator mode is enabled.
    concentrator:        Option<(ConcentratorType, u16, u8)>,
    /// The Basic-cluster date code.
    date_code:           &'static str,
    /// Explicitly requested device type, if any. `None` lets each terminal
    /// `build*` method choose the role's canonical type, so a caller need not
    /// repeat it; a set value is validated against the role.
    device_type:         Option<DeviceType>,
    /// The application endpoints.
    endpoints:           Vec<EndpointConfig, MAX_ENDPOINTS>,
    /// The MAC driver the stack is built on.
    mac:                 M,
    /// The Basic-cluster manufacturer name.
    manufacturer_name:   &'static str,
    /// The Basic-cluster model identifier.
    model_identifier:    &'static str,
    /// The power mode.
    power_mode:          PowerMode,
    /// The Basic-cluster power source.
    power_source:        PowerSource,
    /// The Basic-cluster software build ID.
    sw_build_id:         &'static str,
}

impl<M: MacDriver> DeviceBuilder<M> {
    /// Set the Basic-cluster application version.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn application_version(mut self, version: u8) -> Self {
        self.application_version = version;
        self
    }

    /// Assemble the layer stack into a device of the requested role.
    ///
    /// The role selects the zero-sized `_role` marker and the per-role inline
    /// `role_state` (`R::State::new()`); everything else in the constructed
    /// stack is identical across roles, so this preserves the exact prior
    /// end-device build. `device_type` is the value already resolved and
    /// validated against role `R`.
    #[inline(never)]
    fn assemble<R>(self, device_type: DeviceType) -> ZigbeeDevice<M, R>
    where
        R: DeviceRole,
    {
        // Construct the layer stack: MAC → NWK → APS → ZDO → BDB
        let mut nwk = NwkLayer::new(self.mac, device_type);

        // For sleepy/deep-sleep modes, set rx_on_when_idle = false so the
        // association capability info correctly tells the coordinator we're a
        // SED.
        let rx_on = rx_on_when_idle(self.power_mode);
        nwk.set_rx_on_when_idle(rx_on);

        // Enable concentrator mode if requested
        if let Some((ctype, interval, radius)) = self.concentrator {
            nwk.start_concentrator(ctype, interval, radius);
        }

        let aps = ApsLayer::new(nwk);
        let mut zdo = ZdoLayer::new(aps);

        // Register application endpoints into ZDO so that
        // Simple_Desc_req, Active_EP_req, Match_Desc_req return correct data.
        for endpoint in &self.endpoints {
            // A full endpoint table drops the endpoint from the descriptors.
            zdo.register_endpoint(simple_descriptor(endpoint)).unwrap_or_else(drop);
        }

        // Set IEEE address from MAC layer — deferred to start() since mlme_get
        // is async. For now, leave as default; it will be updated after join.

        // Set node/power descriptors based on device type
        zdo.set_node_descriptor(node_descriptor(device_type, rx_on, self.power_source));
        zdo.set_power_descriptor(PowerDescriptor::default());

        let mut bdb = BdbLayer::new(zdo);
        bdb.attributes_mut().primary_channel_set = self.channel_mask;
        bdb.attributes_mut().secondary_channel_set = ChannelMask::new(0);
        let identify_clusters = build_identify_clusters(&self.endpoints);
        let basic_cluster = BasicCluster::new_with_application_version(
            self.manufacturer_name,
            self.model_identifier,
            self.date_code,
            self.sw_build_id,
            self.application_version,
            self.power_source,
        );

        zigbee_device_fields!(
            emit_device_literal!(bdb);
            endpoints: self.endpoints,
            power_mode: self.power_mode,
            automatic_polling: self.automatic_polling,
            basic_cluster: basic_cluster,
            identify_clusters: identify_clusters,
            channel_mask: self.channel_mask,
            role: R,
        )
    }

    /// Assemble the layer stack into caller-provided storage of the requested
    /// role. The role selects the zero-sized `_role` marker and the per-role
    /// inline `role_state` (`R::State::new()`). `device_type` is the value
    /// already resolved and validated against role `R`.
    #[inline(never)]
    fn assemble_into<R>(
        self,
        device_type: DeviceType,
        slot: &mut MaybeUninit<ZigbeeDevice<M, R>>,
    ) -> &mut ZigbeeDevice<M, R>
    where
        R: DeviceRole,
    {
        let Self {
            application_version,
            automatic_polling,
            channel_mask,
            concentrator,
            date_code,
            device_type: _,
            endpoints,
            mac,
            manufacturer_name,
            model_identifier,
            power_mode,
            power_source,
            sw_build_id,
        } = self;

        let rx_on = rx_on_when_idle(power_mode);
        let identify_clusters = build_identify_clusters(&endpoints);

        let device = slot.as_mut_ptr();
        let bdb_slot =
            field_ptr(device, offset_of!(ZigbeeDevice<M, R>, bdb), |stored: &ZigbeeDevice<M, R>| &stored.bdb);
        // SAFETY: `slot` is valid, aligned storage for the device, so
        // `bdb_slot` is valid, aligned, uninitialized storage for its layer
        // stack.
        unsafe { BdbLayer::write_into(bdb_slot, mac, device_type) }
        // SAFETY: `write_into` above initialized the layer stack at
        // `bdb_slot`, and nothing else refers to it while `bdb` is used.
        let bdb = unsafe { &mut *bdb_slot };
        bdb.attributes_mut().primary_channel_set = channel_mask;
        bdb.attributes_mut().secondary_channel_set = ChannelMask::new(0);

        let nwk = bdb.zdo_mut().aps_mut().nwk_mut();
        nwk.set_rx_on_when_idle(rx_on);
        if let Some((ctype, interval, radius)) = concentrator {
            nwk.start_concentrator(ctype, interval, radius);
        }

        let zdo = bdb.zdo_mut();
        for endpoint in &endpoints {
            // A full endpoint table drops the endpoint from the descriptors.
            zdo.register_endpoint(simple_descriptor(endpoint)).unwrap_or_else(drop);
        }
        zdo.set_node_descriptor(node_descriptor(device_type, rx_on, power_source));
        zdo.set_power_descriptor(PowerDescriptor::default());

        zigbee_device_fields!(
            emit_device_writes!(device);
            endpoints: endpoints,
            power_mode: power_mode,
            automatic_polling: automatic_polling,
            basic_cluster: BasicCluster::new_with_application_version(
                manufacturer_name,
                model_identifier,
                date_code,
                sw_build_id,
                application_version,
                power_source,
            ),
            identify_clusters: identify_clusters,
            channel_mask: channel_mask,
            role: R,
        );

        // SAFETY: `bdb` and every other field of the device were written
        // above (the exhaustiveness guard of `emit_device_writes!` rejects a
        // missing field), so the device is initialized.
        unsafe { slot.assume_init_mut() }
    }

    /// Enable or disable parent polling from `tick()`.
    ///
    /// Disable this when the application owns the SED poll loop and calls
    /// [`ZigbeeDevice::poll`] directly.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn automatic_polling(mut self, enabled: bool) -> Self {
        self.automatic_polling = enabled;
        self
    }

    /// Build the `ZigbeeDevice` with the full BDB→ZDO→APS→NWK→MAC stack.
    ///
    /// Produces an [`EndDevice`]-role device (the default role), preserving
    /// existing `ZigbeeDevice<M>` source. Router advertising is available only
    /// with the `router` feature and a genuine `ParentMacDriver` backend.
    ///
    /// # Panics
    ///
    /// Panics if [`device_type`](Self::device_type) was set to a non-end-device
    /// type — that is a role/device-type misconfiguration, not a valid end
    /// device. Use [`try_build`](Self::try_build) for a non-panicking result.
    #[cfg_attr(
        not(feature = "router"),
        doc = "
```compile_fail
use zigbee_mac::mock;
use zigbee_runtime::ZigbeeDevice;

// A non-router image cannot construct a Router descriptor.
let _ = ZigbeeDevice::builder(mock::Mac::new([0; 8])).build_router();
```
"
    )]
    #[inline]
    pub fn build(self) -> ZigbeeDevice<M, EndDevice> {
        let Some(device_type) = ergonomic_device_type::<EndDevice>(self.device_type) else { build_panic() };
        self.assemble::<EndDevice>(device_type)
    }

    /// Build a coordinator: a parent-role device that forms a centralized
    /// network. Sugar for [`build_router`](Self::build_router) with
    /// [`DeviceType::Coordinator`]; bounded on [`ParentMacDriver`].
    ///
    /// # Panics
    ///
    /// Panics if [`device_type`](Self::device_type) was set to a
    /// non-coordinator type.
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn build_coordinator(mut self) -> ZigbeeDevice<M, Router>
    where
        M: ParentMacDriver,
    {
        if matches!(
            self.device_type,
            Some(device_type) if device_type != DeviceType::Coordinator
        ) {
            build_panic();
        }
        self.device_type = Some(DeviceType::Coordinator);
        self.build_router()
    }

    /// Build a coordinator into caller-provided storage — see
    /// [`build_coordinator`](Self::build_coordinator).
    ///
    /// # Panics
    ///
    /// Panics on a role/device-type mismatch.
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn build_coordinator_into(
        mut self,
        dst: &mut MaybeUninit<ZigbeeDevice<M, Router>>,
    ) -> &mut ZigbeeDevice<M, Router>
    where
        M: ParentMacDriver,
    {
        if matches!(
            self.device_type,
            Some(device_type) if device_type != DeviceType::Coordinator
        ) {
            build_panic();
        }
        self.device_type = Some(DeviceType::Coordinator);
        self.build_router_into(dst)
    }

    /// Build the `ZigbeeDevice` into caller-provided storage.
    ///
    /// This avoids the extra closure frame introduced by
    /// `StaticCell::init_with(|| builder.build())` on small MCUs. Produces an
    /// [`EndDevice`]-role device; use
    /// a `router`-feature build with `ParentMacDriver` for a routing device.
    ///
    /// # Panics
    ///
    /// Panics on a role/device-type mismatch — see [`build`](Self::build). Use
    /// [`try_build_into`](Self::try_build_into) for a non-panicking result.
    #[inline]
    pub fn build_into(self, dst: &mut MaybeUninit<ZigbeeDevice<M, EndDevice>>) -> &mut ZigbeeDevice<M, EndDevice> {
        let Some(device_type) = ergonomic_device_type::<EndDevice>(self.device_type) else { build_panic() };
        self.assemble_into::<EndDevice>(device_type, dst)
    }

    /// Build a forwarding-only [`RelayRouter`] device.
    ///
    /// A relay is an always-on FFD that relays NWK traffic but does not retain
    /// children. It may advertise [`DeviceType::Router`] only in a `router`
    /// build and only with a [`ParentMacDriver`] backend, so an incapable MAC
    /// can never claim router conformance.
    ///
    /// # Panics
    ///
    /// Panics if [`device_type`](Self::device_type) was set to anything other
    /// than [`DeviceType::Router`]. Use
    /// [`try_build_relay`](Self::try_build_relay) for a non-panicking result.
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn build_relay(self) -> ZigbeeDevice<M, RelayRouter>
    where
        M: ParentMacDriver,
    {
        let Some(device_type) = ergonomic_device_type::<RelayRouter>(self.device_type) else { build_panic() };
        self.assemble::<RelayRouter>(device_type)
    }

    /// Build a forwarding-only [`RelayRouter`] device into caller-provided
    /// storage — see [`build_relay`](Self::build_relay).
    ///
    /// # Panics
    ///
    /// Panics on a role/device-type mismatch.
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn build_relay_into(
        self,
        dst: &mut MaybeUninit<ZigbeeDevice<M, RelayRouter>>,
    ) -> &mut ZigbeeDevice<M, RelayRouter>
    where
        M: ParentMacDriver,
    {
        let Some(device_type) = ergonomic_device_type::<RelayRouter>(self.device_type) else { build_panic() };
        self.assemble_into::<RelayRouter>(device_type, dst)
    }

    /// Build a router/parent-role device.
    ///
    /// Bounded on [`ParentMacDriver`]: a MAC backend that cannot accept
    /// children cannot construct a router, so the logical role and the physical
    /// parent capability cannot disagree. Builds as [`DeviceType::Router`]
    /// unless [`device_type`](Self::device_type) selects
    /// [`DeviceType::Coordinator`].
    ///
    /// # Panics
    ///
    /// Panics if [`device_type`](Self::device_type) was set to
    /// [`DeviceType::EndDevice`]. Use
    /// [`try_build_router`](Self::try_build_router) for a non-panicking result.
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn build_router(self) -> ZigbeeDevice<M, Router>
    where
        M: ParentMacDriver,
    {
        let Some(device_type) = ergonomic_device_type::<Router>(self.device_type) else { build_panic() };
        self.assemble::<Router>(device_type)
    }

    /// Build a router/parent-role device into caller-provided storage.
    ///
    /// Bounded on [`ParentMacDriver`] — see [`build_router`](Self::build_router).
    ///
    /// # Panics
    ///
    /// Panics on a role/device-type mismatch.
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn build_router_into(self, dst: &mut MaybeUninit<ZigbeeDevice<M, Router>>) -> &mut ZigbeeDevice<M, Router>
    where
        M: ParentMacDriver,
    {
        let Some(device_type) = ergonomic_device_type::<Router>(self.device_type) else { build_panic() };
        self.assemble_into::<Router>(device_type, dst)
    }

    /// Set the channel mask for scanning.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn channels(mut self, mask: ChannelMask) -> Self {
        self.channel_mask = mask;
        self
    }

    /// Enable concentrator (many-to-one) mode for this device.
    ///
    /// Only valid for Router or Coordinator device types.
    /// - `ctype`: `LowRam` (no Route Record table, so records are re-sent) or
    ///   `HighRam` (routes are cached)
    /// - `interval_secs`: periodic MTOR discovery interval; `0` sends only at
    ///   startup or on an explicit request
    /// - `radius`: hop limit for MTOR RREQ (default 5)
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn concentrator(mut self, ctype: ConcentratorType, interval_secs: u16, radius: u8) -> Self {
        self.concentrator = Some((ctype, interval_secs, radius));
        self
    }

    /// Set the date code (Basic cluster attribute, e.g. "20260325").
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn date_code(mut self, code: &'static str) -> Self {
        self.date_code = code;
        self
    }

    /// Set the device type (Coordinator, Router, `EndDevice`).
    ///
    /// Optional: each terminal `build*` method already selects the role's
    /// canonical device type. Setting a value that disagrees with the chosen
    /// build method's role is rejected by [`BuildError`] rather than silently
    /// overridden — e.g. `.device_type(Router).build()` is an error, and
    /// `.device_type(Coordinator).build_router()` selects a coordinator.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn device_type(mut self, dt: DeviceType) -> Self {
        self.device_type = Some(dt);
        self
    }

    /// Add an endpoint with the given profile, device ID, and cluster
    /// configuration.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub fn endpoint<F>(mut self, endpoint: u8, profile_id: u16, device_id: DeviceId, configure: F) -> Self
    where
        F: FnOnce(EndpointBuilder) -> EndpointBuilder,
    {
        let ep_builder = EndpointBuilder {
            client_clusters: Vec::new(),
            device_id,
            device_version: 1,
            endpoint,
            profile_id,
            server_clusters: Vec::new(),
        };
        let configured = configure(ep_builder);
        // A full endpoint table drops the endpoint.
        self.endpoints
            .push(EndpointConfig {
                endpoint:        configured.endpoint,
                profile_id:      configured.profile_id,
                device_id:       configured.device_id,
                device_version:  configured.device_version,
                server_clusters: configured.server_clusters,
                client_clusters: configured.client_clusters,
            })
            .unwrap_or_else(drop);
        self
    }

    /// Set the manufacturer name (Basic cluster attribute).
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn manufacturer(mut self, name: &'static str) -> Self {
        self.manufacturer_name = name;
        self
    }

    /// Set the model identifier (Basic cluster attribute).
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn model(mut self, model: &'static str) -> Self {
        self.model_identifier = model;
        self
    }

    /// A builder for a device on `mac` with the defaults: no endpoints, an
    /// always-on device on every 2.4 GHz channel that polls automatically,
    /// and the Basic cluster of a generic `zigbee-rs` device.
    #[inline]
    pub const fn new(mac: M) -> Self {
        Self {
            application_version: 1,
            automatic_polling: true,
            channel_mask: ChannelMask::ALL_2_4GHZ,
            concentrator: None,
            date_code: "",
            device_type: None,
            endpoints: Vec::new(),
            mac,
            manufacturer_name: "zigbee-rs",
            model_identifier: "Generic",
            power_mode: PowerMode::AlwaysOn,
            power_source: PowerSource::Unknown,
            sw_build_id: "0.1.0",
        }
    }

    /// Set the power mode (`AlwaysOn`, Sleepy, `DeepSleep`).
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn power_mode(mut self, mode: PowerMode) -> Self {
        self.power_mode = mode;
        self
    }

    /// Set the Basic-cluster power source.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn power_source(mut self, source: PowerSource) -> Self {
        self.power_source = source;
        self
    }

    /// Resolve the effective device type for role `R`, validating any value
    /// the caller set explicitly.
    #[inline]
    const fn resolve_device_type<R>(&self) -> Result<DeviceType, BuildError>
    where
        R: DeviceRole,
    {
        match self.device_type {
            Some(dt) if role_accepts::<R>(dt) => Ok(dt),
            Some(dt) => Err(BuildError::RoleRejectsDeviceType { role: R::NAME, device_type: dt }),
            None => Ok(default_device_type::<R>()),
        }
    }

    /// Set the software build ID.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn sw_build(mut self, build: &'static str) -> Self {
        self.sw_build_id = build;
        self
    }

    /// Fallible [`build`](Self::build): errors instead of panicking when the
    /// configured device type is not an end-device type.
    ///
    /// # Errors
    ///
    /// [`BuildError::RoleRejectsDeviceType`] when the configured device type
    /// is not [`DeviceType::EndDevice`].
    #[inline]
    pub fn try_build(self) -> Result<ZigbeeDevice<M, EndDevice>, BuildError> {
        let device_type = self.resolve_device_type::<EndDevice>()?;
        Ok(self.assemble::<EndDevice>(device_type))
    }

    /// Fallible [`build_into`](Self::build_into).
    ///
    /// # Errors
    ///
    /// [`BuildError::RoleRejectsDeviceType`] when the configured device type
    /// is not [`DeviceType::EndDevice`].
    #[inline]
    pub fn try_build_into(
        self,
        dst: &mut MaybeUninit<ZigbeeDevice<M, EndDevice>>,
    ) -> Result<&mut ZigbeeDevice<M, EndDevice>, BuildError> {
        let device_type = self.resolve_device_type::<EndDevice>()?;
        Ok(self.assemble_into::<EndDevice>(device_type, dst))
    }

    /// Fallible [`build_relay`](Self::build_relay).
    ///
    /// # Errors
    ///
    /// [`BuildError::RoleRejectsDeviceType`] when the configured device type
    /// is not [`DeviceType::Router`].
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn try_build_relay(self) -> Result<ZigbeeDevice<M, RelayRouter>, BuildError>
    where
        M: ParentMacDriver,
    {
        let device_type = self.resolve_device_type::<RelayRouter>()?;
        Ok(self.assemble::<RelayRouter>(device_type))
    }

    /// Fallible [`build_relay_into`](Self::build_relay_into).
    ///
    /// # Errors
    ///
    /// [`BuildError::RoleRejectsDeviceType`] when the configured device type
    /// is not [`DeviceType::Router`].
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn try_build_relay_into(
        self,
        dst: &mut MaybeUninit<ZigbeeDevice<M, RelayRouter>>,
    ) -> Result<&mut ZigbeeDevice<M, RelayRouter>, BuildError>
    where
        M: ParentMacDriver,
    {
        let device_type = self.resolve_device_type::<RelayRouter>()?;
        Ok(self.assemble_into::<RelayRouter>(device_type, dst))
    }

    /// Fallible [`build_router`](Self::build_router).
    ///
    /// # Errors
    ///
    /// [`BuildError::RoleRejectsDeviceType`] when the configured device type
    /// is [`DeviceType::EndDevice`].
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn try_build_router(self) -> Result<ZigbeeDevice<M, Router>, BuildError>
    where
        M: ParentMacDriver,
    {
        let device_type = self.resolve_device_type::<Router>()?;
        Ok(self.assemble::<Router>(device_type))
    }

    /// Fallible [`build_router_into`](Self::build_router_into).
    ///
    /// # Errors
    ///
    /// [`BuildError::RoleRejectsDeviceType`] when the configured device type
    /// is [`DeviceType::EndDevice`].
    #[inline]
    #[cfg(any(feature = "router", test))]
    pub fn try_build_router_into(
        self,
        dst: &mut MaybeUninit<ZigbeeDevice<M, Router>>,
    ) -> Result<&mut ZigbeeDevice<M, Router>, BuildError>
    where
        M: ParentMacDriver,
    {
        let device_type = self.resolve_device_type::<Router>()?;
        Ok(self.assemble_into::<Router>(device_type, dst))
    }
}

/// Builder for configuring a single endpoint's clusters.
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the device profiles name `builder::EndpointBuilder`; the rename belongs to the integration step"
)]
pub struct EndpointBuilder {
    /// The client (output) clusters.
    pub client_clusters: Vec<ClusterId, MAX_CLUSTERS_PER_ENDPOINT>,
    /// The device identifier of the endpoint.
    pub device_id:       DeviceId,
    /// The device version of the endpoint.
    pub device_version:  u8,
    /// The endpoint number (1-240).
    pub endpoint:        u8,
    /// The application profile of the endpoint.
    pub profile_id:      u16,
    /// The server (input) clusters.
    pub server_clusters: Vec<ClusterId, MAX_CLUSTERS_PER_ENDPOINT>,
}

impl EndpointBuilder {
    /// Add a client-side cluster.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub fn cluster_client(mut self, cluster_id: ClusterId) -> Self {
        if self.client_clusters.push(cluster_id).is_err() {
            log::warn!("EndpointBuilder: client cluster table full, dropping cluster 0x{:04X}", cluster_id.0);
        }
        self
    }

    /// Add a server-side cluster to the endpoint descriptor.
    ///
    /// Basic and Identify use the runtime-owned instances configured by
    /// `DeviceBuilder`; other clusters must also be supplied as `ClusterRef`s.
    ///
    /// Without the `groups` feature the runtime has no Groups cluster → APS
    /// group table bridge, so APS would drop every group-addressed frame
    /// while the Groups cluster acknowledged Add Group. A Groups server is
    /// therefore refused (not advertised, commands answer
    /// `UNSUPPORTED_CLUSTER`) instead of silently never receiving groupcasts.
    /// So is a Scenes server, which depends on the endpoint's group
    /// membership (ZCL r8 §3.7.1) and is only given its endpoint's clusters
    /// to store and recall with the `groups` feature.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub fn cluster_server(mut self, cluster_id: ClusterId) -> Self {
        #[cfg(not(feature = "groups"))]
        if matches!(cluster_id, ClusterId::GROUPS | ClusterId::SCENES) {
            log::warn!("EndpointBuilder: Groups/Scenes server needs the `groups` feature; not added");
            return self;
        }
        if self.server_clusters.push(cluster_id).is_err() {
            log::warn!("EndpointBuilder: server cluster table full, dropping cluster 0x{:04X}", cluster_id.0);
        }
        self
    }

    /// Set the device version.
    #[inline]
    #[must_use = "the builder is returned by value"]
    pub const fn device_version(mut self, version: u8) -> Self {
        self.device_version = version;
        self
    }
}

/// The runtime-owned Identify cluster of every endpoint that serves Identify.
fn build_identify_clusters(endpoints: &[EndpointConfig]) -> Vec<EndpointIdentifyCluster, MAX_ENDPOINTS> {
    let mut clusters = Vec::new();
    for endpoint in endpoints {
        if endpoint.server_clusters.contains(&ClusterId::IDENTIFY) {
            // At most one per endpoint, so the endpoint capacity holds them.
            clusters
                .push(EndpointIdentifyCluster { endpoint: endpoint.endpoint, cluster: IdentifyCluster::new() })
                .unwrap_or_else(drop);
        }
    }
    clusters
}

/// Explicit, cold failure for a role/device-type misconfiguration.
///
/// Kept `#[cold]`/`#[inline(never)]` with a static message so the ergonomic
/// build path carries no formatting machinery.
#[cold]
#[inline(never)]
#[expect(
    clippy::panic,
    reason = "the ergonomic `build*` methods document this panic (their `try_build*` twins return the error); making \
              them fallible changes the builder API the router application and kufuchs1/pmg24_rust use, which belongs \
              to the integration step"
)]
fn build_panic() -> ! { panic!("build(): device_type conflicts with the build method's role") }

/// The canonical [`DeviceType`] a role runs as when none was set explicitly.
const fn default_device_type<R>() -> DeviceType
where
    R: DeviceRole,
{
    if R::CAN_ROUTE { DeviceType::Router } else { DeviceType::EndDevice }
}

/// Whether the ergonomic (panicking) build path may proceed for role `R` with
/// `device_type` — `None` means "use the role's canonical type".
///
/// Kept a tiny `const fn` predicate so the sensor's `build()`/`build_into()`
/// carry only a comparison and a cold panic call, not the `BuildError`
/// construction (that lives in the `try_build*` paths).
#[inline]
const fn ergonomic_device_type<R>(device_type: Option<DeviceType>) -> Option<DeviceType>
where
    R: DeviceRole,
{
    match device_type {
        Some(dt) if role_accepts::<R>(dt) => Some(dt),
        Some(_) => None,
        None => Some(default_device_type::<R>()),
    }
}

/// The address of a field of the `S` storage at `slot`: `offset` bytes in,
/// typed by `_field`, which names the field `offset` measures. Only the
/// address is computed (no access), so the storage need not be initialized.
const fn field_ptr<S, T>(slot: *mut S, offset: usize, _field: fn(&S) -> &T) -> *mut T {
    slot.wrapping_byte_add(offset).cast()
}

/// Whether `source` is a mains power source (with or without battery backup).
const fn is_mains_powered(source: PowerSource) -> bool {
    matches!(
        source,
        PowerSource::MainsSinglePhase
            | PowerSource::MainsThreePhase
            | PowerSource::EmergencyMainsConstantlyPowered
            | PowerSource::EmergencyMainsTransferSwitch
            | PowerSource::MainsSinglePhaseWithBatteryBackup
            | PowerSource::MainsThreePhaseWithBatteryBackup
            | PowerSource::EmergencyMainsConstantlyPoweredWithBatteryBackup
            | PowerSource::EmergencyMainsTransferSwitchWithBatteryBackup
    )
}

/// The Node Descriptor of a `device_type` device whose receiver is on when
/// idle as `rx_on` says, powered by `power_source`.
fn node_descriptor(device_type: DeviceType, rx_on: bool, power_source: PowerSource) -> NodeDescriptor {
    let logical_type = match device_type {
        DeviceType::Coordinator => LogicalType::Coordinator,
        DeviceType::Router => LogicalType::Router,
        DeviceType::EndDevice => LogicalType::EndDevice,
        // A logical type of a later NWK revision is described as the most
        // constrained one.
        _unknown => LogicalType::EndDevice,
    };
    NodeDescriptor {
        logical_type,
        // Zigbee PRO security is provided by NWK/APS, not the IEEE
        // 802.15.4 MAC security-capability bit.
        mac_capabilities: node_mac_capabilities(device_type, rx_on, power_source),
        server_mask: node_server_mask(device_type),
        ..NodeDescriptor::default()
    }
}

/// The IEEE 802.15.4 capability information of a `device_type` device whose
/// receiver is on when idle as `rx_on` says, powered by `power_source`.
const fn node_mac_capabilities(device_type: DeviceType, rx_on: bool, power_source: PowerSource) -> u8 {
    let mut capabilities = 0x80; // AllocateAddress
    if matches!(device_type, DeviceType::Coordinator) {
        capabilities |= 0x01; // AlternatePanCoordinator
    }
    if !matches!(device_type, DeviceType::EndDevice) {
        capabilities |= 0x02; // DeviceType: FFD
    }
    if is_mains_powered(power_source) {
        capabilities |= 0x04; // PowerSource: mains
    }
    if rx_on {
        capabilities |= 0x08; // ReceiverOnWhenIdle
    }
    capabilities
}

/// Node Descriptor server mask for `device_type`.
///
/// Always advertises the Core R22 Stack Compliance Revision (bits 9..=15);
/// certified coordinators downgrade a device reporting revision 0 to pre-R21
/// join and security behaviour.
///
/// Service bits are only claimed where the stack actually provides the
/// service: a coordinator forms a centralized network, owns the network key
/// and transports it to joiners, so it is the Primary Trust Center. The
/// Network Manager and cache bits stay clear — this stack answers
/// `Mgmt_NWK_Update_req` but never drives frequency agility, and it keeps no
/// binding or discovery cache on behalf of other devices.
const fn node_server_mask(device_type: DeviceType) -> u16 {
    let services =
        if matches!(device_type, DeviceType::Coordinator) { NodeDescriptor::SERVER_PRIMARY_TRUST_CENTER } else { 0 };
    NodeDescriptor::server_mask(services, STACK_COMPLIANCE_REVISION)
}

/// Whether logical role `R` may run as `device_type`.
///
/// A parent role may be a router or coordinator; a non-parent routing role
/// (relay) may only be a router; a leaf end device may only be an end device.
const fn role_accepts<R>(device_type: DeviceType) -> bool
where
    R: DeviceRole,
{
    if R::IS_PARENT {
        matches!(device_type, DeviceType::Router | DeviceType::Coordinator)
    } else if R::CAN_ROUTE {
        matches!(device_type, DeviceType::Router)
    } else {
        matches!(device_type, DeviceType::EndDevice)
    }
}

/// Whether the receiver stays on when idle in `power_mode`: only an
/// always-on device; a sleepy or deep-sleeping end device turns it off, so
/// its association capability information tells the parent it is a SED.
const fn rx_on_when_idle(power_mode: PowerMode) -> bool {
    match power_mode {
        PowerMode::AlwaysOn => true,
        PowerMode::Sleepy { poll_interval_ms: _, wake_duration_ms: _ }
        | PowerMode::DeepSleep { wake_interval_s: _ } => false,
    }
}

/// The Simple Descriptor ZDO advertises for the application endpoint
/// `endpoint`.
fn simple_descriptor(endpoint: &EndpointConfig) -> SimpleDescriptor {
    let mut input_clusters = Vec::new();
    for cluster in &endpoint.server_clusters {
        // The descriptor holds at least `MAX_CLUSTERS_PER_ENDPOINT` clusters.
        input_clusters.push(cluster.0).unwrap_or_else(drop);
    }
    let mut output_clusters = Vec::new();
    for cluster in &endpoint.client_clusters {
        output_clusters.push(cluster.0).unwrap_or_else(drop);
    }
    SimpleDescriptor {
        endpoint: endpoint.endpoint,
        profile_id: endpoint.profile_id,
        device_id: endpoint.device_id.0,
        device_version: endpoint.device_version,
        input_clusters,
        output_clusters,
    }
}
