use crate::target::LabTarget;
use std::{
    io::{self, Read, Write},
    net::{IpAddr, TcpStream},
    time::{Duration, Instant},
};

mod sealed {
    pub trait Sealed {}
}

/// Opens a connection to a fixed lab target.
///
/// Implementations are provided by this crate so a caller cannot substitute
/// another destination in a production build.
pub trait Dial: sealed::Sealed {
    /// Connect within the given timeout.
    fn dial(&self, target: &LabTarget, timeout: Duration) -> io::Result<TcpStream>;
}

/// Dials the numeric address assigned to a lab host by Compose.
pub struct LabDial;

impl sealed::Sealed for LabDial {}

impl Dial for LabDial {
    fn dial(&self, target: &LabTarget, timeout: Duration) -> io::Result<TcpStream> {
        let address = target.addr();
        if !is_lab_address(address.ip()) {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        TcpStream::connect_timeout(&address, timeout)
    }
}

/// Checks whether an IPv4 or IPv4-mapped address lies in the lab's usable range.
pub fn is_lab_address(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(ip) => ip.to_ipv4_mapped(),
    };
    matches!(ip.map(|ip| ip.octets()), Some([172, 29, 208, 2..=254]))
}

/// Routes named lab endpoints to ephemeral loopback ports for tests.
#[derive(Default)]
#[cfg(any(test, feature = "test-support"))]
pub struct LoopbackDial {
    routes: std::collections::BTreeMap<LabTarget, u16>,
}

#[cfg(any(test, feature = "test-support"))]
impl LoopbackDial {
    /// Starts without any routes.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces the loopback port for the given endpoint.
    pub fn route(&mut self, target: LabTarget, local_port: u16) {
        self.routes.insert(target, local_port);
    }
}

#[cfg(any(test, feature = "test-support"))]
impl sealed::Sealed for LoopbackDial {}

#[cfg(any(test, feature = "test-support"))]
impl Dial for LoopbackDial {
    fn dial(&self, target: &LabTarget, timeout: Duration) -> io::Result<TcpStream> {
        let port = self
            .routes
            .get(target)
            .ok_or(io::ErrorKind::ConnectionRefused)?;
        TcpStream::connect_timeout(&(std::net::Ipv4Addr::LOCALHOST, *port).into(), timeout)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Deadline {
    pub(crate) start: Instant,
    pub(crate) budget: Duration,
}

impl Deadline {
    pub(crate) fn remaining(self) -> io::Result<Duration> {
        let left = self.budget.saturating_sub(self.start.elapsed());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

pub(crate) struct DeadlineStream {
    pub(crate) socket: TcpStream,
    pub(crate) deadline: Deadline,
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(self.deadline.remaining()?))?;
        self.socket.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(self.deadline.remaining()?))?;
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.deadline.remaining()?;
        self.socket.flush()
    }
}
