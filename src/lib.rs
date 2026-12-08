//! Library half of the `tagsweep` binary. Split out so integration tests can
//! drive the registry client directly; it carries no stability promise.

pub mod nexus;
pub mod policy;
pub mod registry;
pub mod report;
pub mod sweep;
pub mod usage;
