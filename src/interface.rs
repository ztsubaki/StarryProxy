use log::{warn,info,debug};
use std::io;
use crate::tun::TunDevice;
use crate::packet::IpPacket;
use crate::raw_socket::RawSocketDevice;
use std::fmt::Display;

pub trait InterfaceDevice {
    async fn recv(&self) -> io::Result<IpPacket>;
    async fn send(&self, packet: &IpPacket) -> io::Result<usize>;
}

enum InterfaceType {
    Tun,
    RawSocket,
}

impl Display for InterfaceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InterfaceType::Tun => write!(f, "TUN"),
            InterfaceType::RawSocket => write!(f, "RawSocket"),
        }
    }
}

pub struct Interface<T: InterfaceDevice> {
    dev: T,
    kind: InterfaceType,
}

impl<T: InterfaceDevice> Interface<T> {
    pub async fn handle<S: InterfaceDevice>(&self,target: &Interface<S>) {
        loop {
            let packet = match self.dev.recv().await {
                Ok(pkt) => pkt,
                Err(e) => {
                    warn!("Error receiving packet: {}", e);
                    continue;
                }
            };
            match packet {
                IpPacket::Ipv4(ipv4_pack) => {
                    info!(
                        "[{}] [IPv4] [{}] {:?} -> {:?}",
                        self.kind,
                        ipv4_pack.get_next_level_protocol(),
                        ipv4_pack.get_source(),
                        ipv4_pack.get_destination(),
                    );
                }
                IpPacket::Ipv6(ipv6_pack) => {
                    info!(
                        "ipv6 packet: {:?} -> {:?}",
                        ipv6_pack.get_source(),
                        ipv6_pack.get_destination(),
                    );
                }
                IpPacket::Other(raw_data) => {
                    info!("raw packet received, len={}", raw_data.len());
                }
            }
        }
    }
    pub fn from_tun(dev: TunDevice) -> Interface<TunDevice> {
        Interface {
            dev,
            kind: InterfaceType::Tun,
        }
    }
    pub fn from_raw_socket(dev: RawSocketDevice) -> Interface<RawSocketDevice> {
        Interface {
            dev,
            kind: InterfaceType::RawSocket,
        }
    }
}
