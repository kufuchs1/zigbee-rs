//! The receive path's macros for the received frame's RSSI (`rx-rssi`).
//!
//! Without the feature they generate no code, so the PHYs and the software
//! MAC carry no `cfg` of their own for it.

/// `Some(indication)` for a frame received from the PHY. With `rx-rssi` the
/// indication's payload also carries the frame's RSSI; without it this is
/// exactly `Some(indication)`.
#[cfg(feature = "rx-rssi")]
macro_rules! rx_indication {
    ($frame:expr, $indication:expr) => {{
        let mut indication = $indication;
        indication.payload.set_rssi_dbm($frame.rssi_dbm());
        Some(indication)
    }};
}

/// `Some(indication)` for a frame received from the PHY (the received
/// frame's RSSI is only carried with `rx-rssi`).
#[cfg(not(feature = "rx-rssi"))]
macro_rules! rx_indication {
    ($frame:expr, $indication:expr) => {
        Some($indication)
    };
}

/// Store a received frame's RSSI (`rx-rssi`): the PHY of a chip backend
/// measures it.
#[cfg(feature = "rx-rssi")]
#[cfg_attr(not(feature = "_efr32s2"), expect(unused_macros, reason = "no chip backend is built"))]
macro_rules! rx_rssi {
    ($frame:expr, $rssi_dbm:expr) => {
        $frame.set_rssi_dbm($rssi_dbm)
    };
}

/// Without `rx-rssi` the arguments are not evaluated and no code is
/// generated.
#[cfg(not(feature = "rx-rssi"))]
#[cfg_attr(not(feature = "_efr32s2"), expect(unused_macros, reason = "no chip backend is built"))]
macro_rules! rx_rssi {
    ($frame:expr, $rssi_dbm:expr) => {};
}
