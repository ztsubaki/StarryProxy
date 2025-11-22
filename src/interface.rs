use crate::physical::PhysicalDevice;
use log::{warn,info};
use std::io;
use crate::tun::TunDevice;
use crate::packet::IpPacket;

pub trait InterfaceDevice {
    async fn recv(&self) -> io::Result<IpPacket>;
    async fn send(&self, packet: &IpPacket) -> io::Result<usize>;
}

enum InterfaceType {
    Tun,
    Physical,
}

pub struct Interface<T: InterfaceDevice> {
    dev: T,
    kind: InterfaceType,
}

impl<T: InterfaceDevice> Interface<T> {
    pub async fn handle<S: InterfaceDevice>(&self,target: &Interface<S>) {
        warn!("Handling interface");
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
                        "ipv4 packet: {:?} -> {:?}",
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
                    info!("raw packet received, len={}", raw_data);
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
    pub fn from_physical(dev: PhysicalDevice) -> Interface<PhysicalDevice> {
        Interface {
            dev,
            kind: InterfaceType::Physical,
        }
    }
}
