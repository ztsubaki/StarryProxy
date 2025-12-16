use crate::packet;
use crate::packet::Packet;
use crate::packet::PacketType;
use crate::queue::PacketQueue;
use crate::raw_socket::RawSocketDevice;
use crate::tun::TunDevice;
use log::{debug, trace, warn};
use std::fmt::Display;
use std::io;
use std::sync::Arc;
use tokio::join;

pub trait InterfaceDevice {
    async fn recv(&self) -> io::Result<Packet>;
    async fn send(&self, packet: Packet) -> io::Result<usize>;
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
            let packet = out_queue.dequeue().await;
            match self.dev.send(packet).await {
                Ok(_size) => {}
                Err(e) => {
                    warn!("Error sending packet: {}", e);
                }
            }
        }
    }
    async fn handle_input(&self, in_queue: Arc<PacketQueue>) {
        loop {
            let mut packet = match self.dev.recv().await {
                Ok(pkt) => pkt,
                Err(e) => {
                    warn!("Error receiving packet: {}", e);
                    continue;
                }
            };
            match packet.l3_protocol {
                crate::packet::L3Protocol::IPv4 => {
                    if packet.get_ttl() == 0 {
                        warn!("Received packet with TTL=0, is this a loop?");
                        continue;
                    }
                    let mut packet_type = PacketType::Other;
                    match packet.l4_protocol {
                        crate::packet::L4Protocol::TCP => match self.kind {
                            InterfaceType::Tun => {
                                if !crate::utils::is_tun_address(
                                    packet.get_origin_destination().unwrap().0,
                                ) {
                                    packet_type = crate::packet::PacketType::TcpOutput;
                                } else if crate::utils::is_tun_address(
                                    packet.get_origin_source().unwrap().0,
                                ) && (packet.get_origin_destination().unwrap().0.3 & 0x03
                                    == 1)
                                    && (packet.get_origin_source().unwrap().0.3 & 0x03 == 2)
                                {
                                    packet_type = crate::packet::PacketType::TcpInput;
                                }
                            }
                            InterfaceType::RawSocket => {
                                unreachable!(
                                    "TCP packets should not be received on RawSocket interface"
                                );
                            }
                        },
                        crate::packet::L4Protocol::UDP => match self.kind {
                            InterfaceType::Tun => {
                                if !crate::utils::is_tun_address(
                                    packet.get_origin_destination().unwrap().0,
                                ) {
                                    packet_type = crate::packet::PacketType::UdpOutput;
                                }
                            }
                            InterfaceType::RawSocket => {
                                if !crate::utils::is_tun_address(
                                    packet.get_origin_source().unwrap().0,
                                ) && !crate::utils::is_tun_address(
                                    packet.get_origin_destination().unwrap().0,
                                ) {
                                    packet_type = crate::packet::PacketType::UdpInput;
                                }
                            }
                        },
                        crate::packet::L4Protocol::ICMP => match self.kind {
                            InterfaceType::Tun => {
                                if packet.is_icmp_echo_request()
                                    && !crate::utils::is_tun_address(
                                        packet.get_origin_destination().unwrap().0,
                                    )
                                {
                                    packet_type = crate::packet::PacketType::IcmpOutput;
                                }
                            }
                            InterfaceType::RawSocket => {
                                if packet.is_icmp_echo_reply()
                                    && !crate::utils::is_tun_address(
                                        packet.get_origin_source().unwrap().0,
                                    )
                                    && !crate::utils::is_tun_address(
                                        packet.get_origin_destination().unwrap().0,
                                    )
                                {
                                    packet_type = crate::packet::PacketType::IcmpInput;
                                }
                            }
                        },
                        crate::packet::L4Protocol::Unknown => {
                            trace!(
                                "Unknown or wrong L4 packet received on {}, ignoring",
                                self.kind
                            );
                            continue;
                        }
                    }
                    packet.set_type(packet_type);
                    if let PacketType::Other = packet_type {
                        continue;
                    }
                }
                crate::packet::L3Protocol::IPv6 => {
                    trace!("IPv6 packet received, ignoring");
                    continue;
                }
                crate::packet::L3Protocol::Unknown => {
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
