//! Library surface for the Yone local CLI control plane.
//!
//! The control listener is deliberately separate from the data plane. It only
//! accepts plain HTTP over an explicitly configured loopback address and
//! requires a bearer token on every request. It never exposes raw config,
//! credentials or environment internals in responses.

pub mod control;
pub mod operator;
