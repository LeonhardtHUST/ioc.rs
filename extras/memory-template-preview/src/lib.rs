//! Optional, in-memory preview of a deliberately small FreeMarker profile.
//! Enable `render` for the `render` function. This is not a sandbox for untrusted input.
#![forbid(unsafe_code)]

#[cfg(feature = "render")]
mod preview;
#[cfg(feature = "render")]
pub use preview::{render, Error, MAX_ALIASES, MAX_JSON, MAX_OUTPUT, MAX_SOURCE};
