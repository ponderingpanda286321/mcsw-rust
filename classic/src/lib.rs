//! MapleStory Classic wire-level packet relay and offline analysis.
//!
//! The crate stays outside the game executable: it decrypts, rewrites, and
//! re-encrypts packets on the wire. `packet` holds transport primitives,
//! `relay` moves bytes between a client and upstream channel server, `fma`
//! derives the live mob table and rewrites attacks, and `session_report`
//! summarizes a captured channel stream.

pub mod fma;
pub mod godmode;
pub mod logger;
pub mod mob_vac;
pub mod packet;
pub mod relay;
pub mod session_report;
