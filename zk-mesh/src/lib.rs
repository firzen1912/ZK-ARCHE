//! ZK-ARCHE Mesh: anonymous, continuous device authentication over EDHOC (exploration prototype).
//! Design: docs/design.md. Plan: ../docs/superpowers/plans/2026-12-27-zk-mesh.md.
pub mod credential;
pub mod device;
pub mod error;
pub mod gossip;
pub mod login;
pub mod nym;
pub mod presentation;
pub mod relay;
pub mod revocation;
pub mod sim;
pub mod simradio;
pub mod tracker;
pub mod verifier;
pub mod verifier_id;
pub mod view;

pub use error::MeshError;
