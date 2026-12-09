#![allow(dead_code)]
// Errors creating the test fixtures are test failures.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

pub mod certs;
pub mod creds;
pub mod fake;
pub mod lab;

use gd_sensors::{
    dial::LoopbackDial,
    http::{Client, Limits},
    target::{LabHost, LabTarget},
};
use std::time::Duration;

pub const TARGET: LabTarget = LabTarget {
    host: LabHost::Lnd,
    port: 8080,
};

pub fn client(port: u16, limits: Limits) -> Client {
    let mut dial = LoopbackDial::new();
    dial.route(TARGET, port);
    Client::new(limits, Box::new(dial))
}

pub fn short_limits() -> Limits {
    Limits {
        connect: Duration::from_millis(300),
        total: Duration::from_millis(300),
        endpoint_total: Duration::from_secs(1),
        ..Limits::LAB
    }
}
