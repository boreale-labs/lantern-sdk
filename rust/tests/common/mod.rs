//! Parts the tests share.
#![allow(dead_code)]

pub mod demo;
pub mod line;
#[cfg(feature = "server")]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]
pub mod peer;
