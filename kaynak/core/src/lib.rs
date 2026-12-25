//! Sinkid DPI'ın arayüzden bağımsız kısmı: paket motoru, şifreli DNS, servis ve kurulum.

pub mod apps;
pub mod config;
pub mod controller;
pub mod crypto;
pub mod desync;
pub mod diag;
pub mod divert;
pub mod dns;
pub mod engine;
pub mod feedback;
pub mod i18n;
pub mod methods;
pub mod network;
pub mod packet;
pub mod pipe;
pub mod probe;
pub mod quality;
pub mod quic;
pub mod setup;
pub mod speed;
pub mod sys;
pub mod update;
pub mod windns;
