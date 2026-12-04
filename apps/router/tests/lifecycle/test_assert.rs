//! Assertions of the tests that hand back the value they check.
//!
//! A test or fixture that needs the value inside an `Option` or a `Result`
//! asserts that it is there and goes on with it. Where it is missing, the
//! assertion fails the test. The `return` after it is never taken: it only
//! gives the type checker a value of the enclosing function's return type,
//! which therefore implements `Default` (`()`, `Option`, a frame, a count).
//!
//! The macros expand to a `match` on the checked expression, so that its
//! temporaries live to the end of the enclosing statement, as they do for
//! `assert_eq!`: the value may borrow from them.

/// The value inside the `Option` `$option`, asserted to be `Some`, with
/// the message `$message` if it is not.
macro_rules! assert_some {
    ($option:expr $(,)?) => {
        assert_some!($option, "{} is None", stringify!($option))
    };
    ($option:expr, $($message:tt)+) => {
        match $option {
            Some(value) => value,
            option @ None => {
                assert!(option.is_some(), $($message)+);
                return Default::default();
            },
        }
    };
}

/// The value inside the `Result` `$result`, asserted to be `Ok`, with the
/// message `$message` (followed by the error) if it is not.
macro_rules! assert_ok {
    ($result:expr $(,)?) => {
        assert_ok!($result, stringify!($result))
    };
    ($result:expr, $message:expr $(,)?) => {
        match $result {
            Ok(value) => value,
            result @ Err(_) => {
                assert!(result.as_ref().ok().is_some(), "{} failed: {:?}", $message, result.as_ref().err());
                return Default::default();
            },
        }
    };
}
