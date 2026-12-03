//! Built-in GPD command → ZCL command translation of a GP sink.
//!
//! The mapping is the default translation table of the certified Silicon
//! Labs GP sink (`gecko_sdk` `protocol/zigbee/app/framework/plugin/
//! green-power-server/green-power-server-gpd-cmd-maps.c`,
//! `emberGpDefaultTranslationTable` and
//! `sli_zigbee_af_gp_forward_gpd_to_mapped_endpoint`): On/Off/Toggle go to
//! the On/Off cluster, the Level Control commands to the Level Control
//! cluster with a preconfigured move/step mode followed by the GPD payload.
//! Only commands with an unambiguous ZCL counterpart are translated; every
//! other command (scenes, colour, generic switch, attribute reports, ...)
//! is passed to the application untranslated.

pub mod gpd_cmd;

use gpd_cmd::{
    LEVEL_CONTROL_STOP,
    MOVE_DOWN,
    MOVE_DOWN_WITH_ON_OFF,
    MOVE_UP,
    MOVE_UP_WITH_ON_OFF,
    OFF,
    ON,
    RELEASE,
    STEP_DOWN,
    STEP_DOWN_WITH_ON_OFF,
    STEP_UP,
    STEP_UP_WITH_ON_OFF,
    TOGGLE,
};
use heapless::Vec;

/// ZCL On/Off cluster.
pub const ON_OFF_CLUSTER: u16 = 0x0006;
/// ZCL Level Control cluster.
pub const LEVEL_CONTROL_CLUSTER: u16 = 0x0008;
/// Largest translated ZCL payload: mode, step size, transition time.
pub const MAX_TRANSLATED_PAYLOAD: usize = 4;
/// ZCL Level Control Move.
const MOVE: u8 = 0x01;
/// ZCL Level Control Step.
const STEP: u8 = 0x02;
/// ZCL Level Control Stop.
const STOP: u8 = 0x03;
/// ZCL Level Control Move (with On/Off).
const MOVE_WITH_ON_OFF: u8 = 0x05;
/// ZCL Level Control Step (with On/Off).
const STEP_WITH_ON_OFF: u8 = 0x06;
/// Move / step mode up.
const UP: u8 = 0x00;
/// Move / step mode down.
const DOWN: u8 = 0x01;
/// ZCL On/Off Off.
const ZCL_OFF: u8 = 0x00;
/// ZCL On/Off On.
const ZCL_ON: u8 = 0x01;
/// ZCL On/Off Toggle.
const ZCL_TOGGLE: u8 = 0x02;
/// The default Move rate ("use the default move rate").
const DEFAULT_RATE: u8 = 0xFF;
/// The Step transition time "as fast as able".
const AS_FAST_AS_ABLE: [u8; 2] = [0xFF, 0xFF];

/// A ZCL cluster-specific command (client → server) produced from a GPD
/// command.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Translation {
    /// ZCL cluster.
    pub cluster_id: u16,
    /// ZCL cluster-specific command identifier.
    pub command_id: u8,
    /// ZCL command payload.
    pub payload:    Vec<u8, MAX_TRANSLATED_PAYLOAD>,
}

/// The Level Control command `command_id` with `mode` (up or down) and the
/// GPD Move rate or Step size and transition time, `None` when the GPD
/// payload does not match the GPD command format.
fn level(command_id: u8, mode: u8, gpd_payload: &[u8], step: bool) -> Option<Translation> {
    let mut payload = Vec::new();
    payload.push(mode).ok()?;
    match (step, gpd_payload) {
        // GPD Step: step size, then an optional 2-byte transition time.
        // Without it the ZCL Step gets 0xFFFF, "as fast as able" (ZCL r8
        // §3.10.2.4.3.3).
        (true, &[size]) => {
            payload.push(size).ok()?;
            payload.extend_from_slice(&AS_FAST_AS_ABLE).ok()?;
        },
        (true, &[_, _, _]) => payload.extend_from_slice(gpd_payload).ok()?,
        // GPD Move: optional rate; without it 0xFF, the default rate
        // (`gecko_sdk` `sli_zigbee_af_gp_forward_gpd_to_mapped_endpoint`).
        (false, &[]) => payload.push(DEFAULT_RATE).ok()?,
        (false, &[rate]) => payload.push(rate).ok()?,
        _ => return None,
    }
    Some(Translation { cluster_id: LEVEL_CONTROL_CLUSTER, command_id, payload })
}

/// The payload-less command `command_id` of `cluster_id`, `None` when the
/// GPD command carried a payload.
fn without_payload(cluster_id: u16, command_id: u8, gpd_payload: &[u8]) -> Option<Translation> {
    gpd_payload.is_empty().then(|| Translation { cluster_id, command_id, payload: Vec::new() })
}

/// Translate a GPD command into the ZCL command for the sink's application
/// endpoint, or `None` when it has no built-in translation (or a payload
/// that does not match the GPD command format).
#[inline]
#[must_use = "the translation is only computed"]
pub fn translate(gpd_command: u8, gpd_payload: &[u8]) -> Option<Translation> {
    match gpd_command {
        OFF => without_payload(ON_OFF_CLUSTER, ZCL_OFF, gpd_payload),
        ON => without_payload(ON_OFF_CLUSTER, ZCL_ON, gpd_payload),
        TOGGLE => without_payload(ON_OFF_CLUSTER, ZCL_TOGGLE, gpd_payload),
        RELEASE | LEVEL_CONTROL_STOP => without_payload(LEVEL_CONTROL_CLUSTER, STOP, gpd_payload),
        MOVE_UP => level(MOVE, UP, gpd_payload, false),
        MOVE_DOWN => level(MOVE, DOWN, gpd_payload, false),
        STEP_UP => level(STEP, UP, gpd_payload, true),
        STEP_DOWN => level(STEP, DOWN, gpd_payload, true),
        MOVE_UP_WITH_ON_OFF => level(MOVE_WITH_ON_OFF, UP, gpd_payload, false),
        MOVE_DOWN_WITH_ON_OFF => level(MOVE_WITH_ON_OFF, DOWN, gpd_payload, false),
        STEP_UP_WITH_ON_OFF => level(STEP_WITH_ON_OFF, UP, gpd_payload, true),
        STEP_DOWN_WITH_ON_OFF => level(STEP_WITH_ON_OFF, DOWN, gpd_payload, true),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{LEVEL_CONTROL_CLUSTER, MAX_TRANSLATED_PAYLOAD, ON_OFF_CLUSTER, gpd_cmd, translate};
    use heapless::Vec;

    /// The cluster, command and payload `translate` gives for `command`.
    fn translated(command: u8, payload: &[u8]) -> Option<(u16, u8, Vec<u8, MAX_TRANSLATED_PAYLOAD>)> {
        translate(command, payload)
            .map(|translation| (translation.cluster_id, translation.command_id, translation.payload))
    }

    /// The ZCL command identifier `translate` gives for `command`.
    fn command_id(command: u8, payload: &[u8]) -> Option<u8> {
        translated(command, payload).map(|(_, command_id, _)| command_id)
    }

    /// The ZCL payload `translate` gives for `command`.
    fn zcl_payload(command: u8, payload: &[u8]) -> Option<Vec<u8, MAX_TRANSLATED_PAYLOAD>> {
        translated(command, payload).map(|(_, _, zcl)| zcl)
    }

    #[test]
    fn switch_commands_map_to_on_off() {
        assert_eq!(translated(0x20, &[]).map(|(cluster, _, _)| cluster), Some(ON_OFF_CLUSTER));
        assert_eq!(command_id(0x20, &[]), Some(0x00));
        assert_eq!(command_id(0x21, &[]), Some(0x01));
        assert_eq!(command_id(0x22, &[]), Some(0x02));
        // Off/On/Toggle carry no payload.
        assert_eq!(translated(0x22, &[0x01]), None);
    }

    #[test]
    fn level_commands_carry_mode_and_gpd_payload() {
        let (cluster, command, payload) = assert_some!(translated(gpd_cmd::MOVE_DOWN, &[0x20]));
        assert_eq!((cluster, command), (LEVEL_CONTROL_CLUSTER, 0x01));
        assert_eq!(payload.as_slice(), &[0x01, 0x20]);
        // Missing rate: default rate 0xFF.
        assert_eq!(assert_some!(zcl_payload(gpd_cmd::MOVE_UP, &[])).as_slice(), &[0x00, 0xFF]);
        assert_eq!(assert_some!(zcl_payload(gpd_cmd::STEP_UP, &[0x10, 0x0A, 0x00])).as_slice(), &[
            0x00, 0x10, 0x0A, 0x00
        ]);
        assert_eq!(assert_some!(zcl_payload(gpd_cmd::STEP_DOWN_WITH_ON_OFF, &[0x10])).as_slice(), &[
            0x01, 0x10, 0xFF, 0xFF
        ]);
        assert_eq!(command_id(gpd_cmd::STEP_UP_WITH_ON_OFF, &[0x10]), Some(0x06));
        assert_eq!(command_id(gpd_cmd::MOVE_UP_WITH_ON_OFF, &[]), Some(0x05));
        assert_eq!(command_id(gpd_cmd::LEVEL_CONTROL_STOP, &[]), Some(0x03));
        assert_eq!(command_id(gpd_cmd::RELEASE, &[]), Some(0x03));
        assert_eq!(translated(gpd_cmd::STEP_UP, &[0x10, 0x00]), None);
        assert_eq!(translated(gpd_cmd::MOVE_UP, &[1, 2]), None);
    }

    #[test]
    fn reports_and_unknown_commands_are_not_translated() {
        assert_eq!(translated(0xA2, &[0x02, 0x04]), None);
        assert_eq!(translated(0x60, &[]), None);
        assert_eq!(translated(0x10, &[]), None);
    }
}
