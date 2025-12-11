use crate::packet::IpPacket;
use crate::queue::PacketQueue;
use crate::raw_socket::RawSocketDevice;
use crate::tun::TunDevice;
use log::{debug, warn};
use std::fmt::Display;
use std::io;
use std::sync::Arc;
use tokio::join;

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
    pub async fn handle(&self, in_queue: Arc<PacketQueue>, out_queue: Arc<PacketQueue>) {
        join!(self.handle_input(in_queue), self.handle_output(out_queue));
    }
    async fn handle_output(&self, out_queue: Arc<PacketQueue>) {
        loop {
            let mut packet = out_queue.dequeue().await;
            if let IpPacket::Ipv4(ref mut ipv4_pack) = packet {
                ipv4_pack.set_ttl(ipv4_pack.get_ttl().saturating_sub(1));
                let checksum = pnet::packet::ipv4::checksum(&ipv4_pack.to_immutable());
                ipv4_pack.set_checksum(checksum);
            }
            match self.dev.send(&packet).await {
                Ok(_size) => {}
                Err(e) => {
                    warn!("Error sending packet: {}", e);
                }
            }
        }
    }
    async fn handle_input(&self, in_queue: Arc<PacketQueue>) {
        loop {
            let packet = match self.dev.recv().await {
                Ok(pkt) => pkt,
                Err(e) => {
                    warn!("Error receiving packet: {}", e);
                    continue;
                }
            };
            if let IpPacket::Ipv4(ref ipv4_pack) = packet {
                if ipv4_pack.get_ttl() == 0 {
                    continue;
                }
            }
            in_queue.enqueue(packet).await;
        }
    }
}
pub fn new_tun(ip: (u8, u8, u8, u8), mask: (u8, u8, u8, u8)) -> Interface<TunDevice> {
    let dev = TunDevice::new(ip, mask).unwrap();
    Interface {
        dev,
        kind: InterfaceType::Tun,
    }
}

pub fn new_raw_socket() -> Interface<RawSocketDevice> {
    let dev = RawSocketDevice::new().unwrap();
    Interface {
        dev,
        kind: InterfaceType::RawSocket,
    }
}
