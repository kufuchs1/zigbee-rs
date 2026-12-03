//! Default Response command (0x0B).

use crate::ZclStatus;

/// Default Response payload (command 0x0B).
///
/// Sent in reply to any command that does not have a cluster-specific response,
/// unless the sender set "disable default response" in the frame control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-tests builds responses with struct literals; the switch to a constructor belongs to the \
              integration step"
)]
pub struct DefaultResponse {
    /// The command ID that this is a response to.
    pub command_id: u8,
    /// Status result for the command.
    pub status:     ZclStatus,
}

impl DefaultResponse {
    /// Parse from ZCL payload (2 bytes: `command_id` + `status`).
    #[inline]
    #[must_use = "the response is only parsed"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let [command_id, status, ..] = *data else { return None };
        Some(Self { command_id, status: ZclStatus::from_u8(status) })
    }

    /// Serialize to ZCL payload bytes. Returns bytes written (2, or 0 when
    /// `buf` is shorter).
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> usize {
        let Some(out) = buf.first_chunk_mut::<2>() else { return 0 };
        *out = [self.command_id, u8::from(self.status)];
        2
    }
}
