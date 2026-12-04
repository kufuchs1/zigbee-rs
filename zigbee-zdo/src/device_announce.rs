//! `Device_annce` (ZDP cluster 0x0013).
//!
//! After a device joins a network it broadcasts a `Device_annce` so that
//! other devices can update their address mappings.

use crate::{
    DEVICE_ANNCE,
    ZdoError,
    ZdoLayer,
    codec::{Reader, Writer},
};
use zigbee_mac::MacDriver;
use zigbee_types::{IeeeAddress, ShortAddress};

// ── Device_annce payload ────────────────────────────────────────

/// `Device_annce` frame (11 bytes after the ZDP TSN).
///
/// ```text
/// NWK_addr(2) | IEEE_addr(8) | capability(1)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceAnnounce {
    /// MAC capability flags of the announcing device.
    pub capability: u8,
    /// IEEE address of the announcing device.
    pub ieee_addr:  IeeeAddress,
    /// Short address of the announcing device.
    pub nwk_addr:   ShortAddress,
}

impl DeviceAnnounce {
    /// On-the-wire size in bytes.
    pub const WIRE_SIZE: usize = 11;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(capability: u8, ieee_addr: IeeeAddress, nwk_addr: ShortAddress) -> Self {
        Self { capability, ieee_addr, nwk_addr }
    }

    /// Parse a `Device_annce` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the payload is shorter than
    /// [`Self::WIRE_SIZE`].
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let nwk_addr = reader.short_address()?;
        let ieee_addr = reader.array()?;
        Ok(Self { capability: reader.byte()?, ieee_addr, nwk_addr })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is shorter than
    /// [`Self::WIRE_SIZE`].
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() < Self::WIRE_SIZE {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.short_address(self.nwk_addr)?;
        writer.put(&self.ieee_addr)?;
        writer.byte(self.capability)?;
        Ok(writer.len())
    }
}

// ── ZdoLayer methods ────────────────────────────────────────────

impl<M: MacDriver> ZdoLayer<M> {
    /// Process an incoming `Device_annce` (called by the handler).
    ///
    /// Updates the NWK neighbor table with the announced address mapping.
    pub(crate) fn process_device_annce(&mut self, payload: &[u8]) -> Result<DeviceAnnounce, ZdoError> {
        let annce = DeviceAnnounce::parse(payload)?;
        log::info!(
            "Device_annce: NWK=0x{:04X} IEEE={:02X?} cap=0x{:02X}",
            annce.nwk_addr.get(),
            annce.ieee_addr,
            annce.capability,
        );
        // Update the NWK address map with the announced short/IEEE pairing.
        // R22 §3.6.1.9.2 lists `Device_annce` as one of the places an address
        // conflict is detected, so this goes through the NWK layer's conflict
        // check rather than overwriting the mapping unconditionally; a conflict
        // is parked as a NWK lifecycle outcome for the runtime.
        self.nwk_mut().note_announced_address(annce.nwk_addr, annce.ieee_addr);
        Ok(annce)
    }

    /// Broadcast a `Device_annce` for this node (should be called after join).
    ///
    /// # Errors
    ///
    /// The APS layer's error when the broadcast cannot be sent.
    #[inline]
    pub async fn send_device_annce(&mut self) -> Result<(), ZdoError> {
        let annce = DeviceAnnounce {
            capability: self.node_descriptor().mac_capabilities,
            ieee_addr:  self.local_ieee_addr(),
            nwk_addr:   self.local_nwk_addr(),
        };

        // TSN + payload
        let mut buf = [0_u8; 1 + DeviceAnnounce::WIRE_SIZE];
        let mut writer = Writer::new(&mut buf);
        writer.byte(self.next_seq())?;
        let len = annce.serialize(writer.tail())?;
        writer.skip(len)?;

        self.send_zdp_broadcast(DEVICE_ANNCE, &buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::{DeviceAnnounce, ShortAddress, ZdoError};

    /// A `Device_annce` written and read back at compile time.
    const _: () = {
        let annce = DeviceAnnounce::new(0x8E, [1, 2, 3, 4, 5, 6, 7, 8], ShortAddress::new(0x1234));
        let mut buf = [0_u8; DeviceAnnounce::WIRE_SIZE];
        assert!(matches!(annce.serialize(&mut buf), Ok(DeviceAnnounce::WIRE_SIZE)), "the announcement size differs");
        assert!(buf == [0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8, 0x8E], "the announcement is written differently");
        assert!(
            matches!(
                DeviceAnnounce::parse(&buf),
                Ok(DeviceAnnounce { capability: 0x8E, ieee_addr: [1, 2, 3, 4, 5, 6, 7, 8], nwk_addr })
                    if nwk_addr.get() == 0x1234
            ),
            "the announcement is read differently"
        );
        assert!(matches!(DeviceAnnounce::parse(&buf[..10]), Err(ZdoError::InvalidLength)), "a cut one parses");
        assert!(matches!(annce.serialize(&mut [0; 10]), Err(ZdoError::BufferTooSmall)), "a short buffer is filled");
    };
}
