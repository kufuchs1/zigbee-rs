/// Await a future with its state machine emitted out of line.
///
/// An `async fn` body compiles to a coroutine whose resume function is a
/// separate MIR body, and `#[inline(never)]` on the `async fn` applies to
/// the constructor that returns the future rather than to that resume
/// function. A future awaited from exactly one place is therefore folded
/// into its caller's state machine however it is annotated, which is how
/// the runtime's tick and receive futures grow into single functions of
/// tens of kilobytes.
///
/// Polling through `Pin<&mut dyn Future>` puts the resume function behind a
/// vtable, so it is emitted once as its own function and the caller keeps
/// only the poll loop. The future is still pinned in the caller's own
/// coroutine frame, where an inline `.await` would also have put it, so
/// this costs one static vtable, one indirect call, and whatever the
/// coroutine layout can no longer overlap now that the sub-future is one
/// opaque blob — measured at +480 bytes of frame for the whole TLSR8258
/// router tick and receive path against 16.7 KiB of flash.
///
/// It must stay a macro: wrapping the same thing in a generic `async fn`
/// makes the caller hold the moved-from temporary *and* the wrapper
/// coroutine across the await, so every outlined future's state is stored
/// twice. That form measured +13.8 KiB of coroutine frame on the same
/// build, past the 16 KiB SVC stack.
///
/// Use it for large sub-futures awaited once — periodic maintenance,
/// lifecycle transitions, per-frame processing. On a small leaf call the
/// vtable and the indirect call cost more than the inlining saves.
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
