use pnet::packet::ipv4::MutableIpv4Packet;
use pnet::packet::ipv6::MutableIpv6Packet;
use pnet::packet::tcp::TcpFlags::{ACK, FIN, RST, SYN};
use pnet::packet::{Packet, icmp};
use std::fmt::Display;

pub enum IpPacket {
    Ipv4(MutableIpv4Packet<'static>),
    Ipv6(MutableIpv6Packet<'static>),
    Other(Vec<u8>),
}

pub enum IpNextPacket<'a> {
    Tcp(pnet::packet::tcp::TcpPacket<'a>),
    Udp(pnet::packet::udp::UdpPacket<'a>),
    Icmp(pnet::packet::icmp::IcmpPacket<'a>),
    Other,
}

impl IpPacket {
    pub fn from_ip(data: &[u8]) -> IpPacket {
        if let Some(ipv4_packet) = MutableIpv4Packet::owned(data.to_vec()) {
            IpPacket::Ipv4(ipv4_packet)
        } else if let Some(ipv6_packet) = MutableIpv6Packet::owned(data.to_vec()) {
            IpPacket::Ipv6(ipv6_packet)
        } else {
            IpPacket::Other(data.to_vec())
        }
    }
    pub fn next_level_packet<'a>(&'a self) -> IpNextPacket<'a> {
        match self {
            IpPacket::Ipv4(ipv4_pack) => match ipv4_pack.get_next_level_protocol() {
                pnet::packet::ip::IpNextHeaderProtocols::Tcp => {
                    if let Some(tcp_pack) = pnet::packet::tcp::TcpPacket::new(ipv4_pack.payload()) {
                        IpNextPacket::Tcp(tcp_pack)
                    } else {
                        IpNextPacket::Other
                    }
                }
                pnet::packet::ip::IpNextHeaderProtocols::Udp => {
                    if let Some(udp_pack) = pnet::packet::udp::UdpPacket::new(ipv4_pack.payload()) {
                        IpNextPacket::Udp(udp_pack)
                    } else {
                        IpNextPacket::Other
                    }
                }
                pnet::packet::ip::IpNextHeaderProtocols::Icmp => {
                    if let Some(icmp_pack) =
                        pnet::packet::icmp::IcmpPacket::new(ipv4_pack.payload())
                    {
                        IpNextPacket::Icmp(icmp_pack)
                    } else {
                        IpNextPacket::Other
                    }
                }
                _ => IpNextPacket::Other,
            },
            IpPacket::Ipv6(_ipv6_pack) => {
                // IPv6 next level protocol parsing can be added here
                IpNextPacket::Other
            }
            IpPacket::Other(_) => IpNextPacket::Other,
        }
    }
}

impl Display for IpPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpPacket::Ipv4(ipv4_pack) => match self.next_level_packet() {
                IpNextPacket::Tcp(tcp_packet) => {
                    let mut flags = String::new();
                    if (tcp_packet.get_flags() & ACK) != 0 {
                        flags = format!("{}[ACK]", flags);
                    }
                    if (tcp_packet.get_flags() & RST) != 0 {
                        flags = format!("{}[RST]", flags);
                    }
                    if (tcp_packet.get_flags() & SYN) != 0 {
                        flags = format!("{}[SYN]", flags);
                    }
                    if (tcp_packet.get_flags() & FIN) != 0 {
                        flags = format!("{}[FIN]", flags);
                    }
                    write!(
                        f,
                        "[IPv4][{}][{}][{}]{} {:?}:{} -> {:?}:{}",
                        ipv4_pack.get_total_length(),
                        ipv4_pack.get_next_level_protocol(),
                        tcp_packet.payload().len(),
                        flags,
                        ipv4_pack.get_source(),
                        tcp_packet.get_source(),
                        ipv4_pack.get_destination(),
                        tcp_packet.get_destination()
                    )
                }
                IpNextPacket::Udp(udp_packet) => {
                    write!(
                        f,
                        "[IPv4][{}][{}] {:?}:{} -> {:?}:{}",
                        ipv4_pack.get_next_level_protocol(),
                        udp_packet.get_length() - 8,
                        ipv4_pack.get_source(),
                        udp_packet.get_source(),
                        ipv4_pack.get_destination(),
                        udp_packet.get_destination()
                    )
                }
                IpNextPacket::Icmp(icmp_packet) => {
                    let icmp_type = match icmp_packet.get_icmp_type() {
                        icmp::IcmpTypes::EchoReply => "Echo Reply",
                        icmp::IcmpTypes::DestinationUnreachable => "Destination Unreachable",
                        icmp::IcmpTypes::SourceQuench => "Source Quench",
                        icmp::IcmpTypes::RedirectMessage => "Redirect",
                        icmp::IcmpTypes::EchoRequest => "Echo Request",
                        icmp::IcmpTypes::TimeExceeded => "Time Exceeded",
                        icmp::IcmpTypes::ParameterProblem => "Parameter Problem",
                        icmp::IcmpTypes::Timestamp => "Timestamp Request",
                        icmp::IcmpTypes::TimestampReply => "Timestamp Reply",
                        _ => "Other",
                    };
                    if let Some(echo_packet) =
                        icmp::echo_request::EchoRequestPacket::new(icmp_packet.packet())
                    {
                        write!(
                            f,
                            "[IPv4][{}][{}][{}][id:{}] {:?} -> {:?}",
                            ipv4_pack.get_next_level_protocol(),
                            ipv4_pack.get_total_length() - ipv4_pack.get_header_length() as u16,
                            icmp_type,
                            echo_packet.get_identifier(),
                            ipv4_pack.get_source(),
                            ipv4_pack.get_destination(),
                        )
                    } else {
                        write!(
                            f,
                            "[IPv4][{}][{}][{}] {:?} -> {:?}",
                            ipv4_pack.get_next_level_protocol(),
                            ipv4_pack.get_total_length() - ipv4_pack.get_header_length() as u16,
                            icmp_type,
                            ipv4_pack.get_source(),
                            ipv4_pack.get_destination(),
                        )
                    }
                }
                _ => {
                    write!(
                        f,
                        "[IPv4][{}][{}] {:?} -> {:?}",
                        ipv4_pack.get_next_level_protocol(),
                        ipv4_pack.get_total_length() - ipv4_pack.get_header_length() as u16,
                        ipv4_pack.get_source(),
                        ipv4_pack.get_destination(),
                    )
                }
            },
            IpPacket::Ipv6(ipv6_pack) => {
                write!(
                    f,
                    "[IPv6][{}][{}] {:?} -> {:?}",
                    ipv6_pack.get_next_header(),
                    ipv6_pack.get_payload_length(),
                    ipv6_pack.get_source(),
                    ipv6_pack.get_destination(),
                )
            }
            IpPacket::Other(raw_data) => {
                write!(f, "[Raw][len={}] ", raw_data.len())
            }
        }
    }
}
