//! Static audit of third-party agent skills before install.
//!
//! The binary in `src/main.rs` is a thin CLI over these modules.
pub mod scan;
pub mod sha256;
