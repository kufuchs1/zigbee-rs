//! The awaiting macros of the lifecycle steps.

/// Await a future through a `dyn Future` reference so its generated code stays
/// out of the awaiting coroutine.
///
/// `.await` on an `async fn` embeds *both* the callee's state and its code in
/// the caller's coroutine, so a lifecycle step that is awaited from several
/// textual places is emitted once per call site. The joined router step awaits
/// the same persistence and child-lifecycle steps two or three times each
/// (before receive, after parent-command staging, and after the tick), which
/// made one flattened `step_joined` coroutine dominate the Telink router image.
///
/// Pinning the future here and erasing it to `Pin<&mut dyn Future>` keeps its
/// state pinned in this frame — no allocation, no extra transient stack — while
/// forcing the callee's body to be emitted once, out of line. This mirrors the
/// identical `zigbee-runtime` idiom used in `ZigbeeDevice::tick_joined`.
macro_rules! await_out_of_line {
    ($future:expr) => {{
        let future = core::pin::pin!($future);
        let future: core::pin::Pin<&mut dyn core::future::Future<Output = _>> = future;
        future.await
    }};
}

/// Await a sub-future (`zigbee_types::await_in_place!`). A target whose
/// backend copies a constructed future into a caller poll-frame temporary
/// can construct it in its pinned slot here (`emplace_future`, as the
/// TLSR8258 backend did at commit 09c8223); every supported target keeps a
/// plain `.await`.
macro_rules! await_in_place {
    ($future:expr) => {
        $future.await
    };
}
