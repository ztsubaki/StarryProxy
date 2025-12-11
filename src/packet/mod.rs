use pnet::packet::ipv4::MutableIpv4Packet;
use pnet::packet::ipv6::MutableIpv6Packet;
use pnet::packet::tcp::TcpFlags::{ACK, FIN, RST, SYN};
use pnet::packet::{Packet, icmp};
use std::fmt::Display;
use tokio::sync::RwLock;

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

enum l3Protocol {
    IPv4,
    IPv6,
    Unknown,
}

enum l4Protocol {
    TCP,
    UDP,
    ICMP,
    Unknown,
}

struct NewPacket {
    data: RwLock<Vec<u8>>,
    l3_protocol: l3Protocol,
    l4_protocol: l4Protocol,
}

impl NewPacket {
    pub fn new(data: &[u8]) -> Self {
        let mut l3_protocol = l3Protocol::Unknown;
        let mut l4_protocol = l4Protocol::Unknown;
        if Self::check_ipv4(data) {
            l3_protocol = l3Protocol::IPv4;
        } else if Self::check_ipv6(data) {
            l3_protocol = l3Protocol::IPv6;
        }
        if let l3Protocol::IPv4 = l3_protocol {
            let source = ((data[12] as u32) << 24)
                + ((data[13] as u32) << 16)
                + ((data[14] as u32) << 8)
                + data[15] as u32;
            let destination = ((data[16] as u32) << 24)
                + ((data[17] as u32) << 16)
                + ((data[18] as u32) << 8)
                + data[19] as u32;
            let protocol = data[9];
            match protocol {
                6 => {
                    if Self::check_tcp(&data[20..], source, destination) {
                        l4_protocol = l4Protocol::TCP;
                    }
                }
                17 => {
                    if Self::check_udp(&data[20..], source, destination) {
                        l4_protocol = l4Protocol::UDP;
                    }
                }
                1 => l4_protocol = l4Protocol::ICMP,
                _ => l4_protocol = l4Protocol::Unknown,
            }
        }
        NewPacket {
            data: RwLock::new(data.to_vec()),
            l3_protocol,
            l4_protocol,
        }
    }
    fn check_ipv4(data: &[u8]) -> bool {
        if data.len() < 20 {
            return false;
        }
        let version = data[0] >> 4;
        if version != 4 {
            return false;
        }
        let ihl = data[0] & 0x0F;
        if ihl < 5 || (ihl * 4) as usize > data.len() {
            return false;
        }
        let total_length = ((data[2] as u16) << 8) + data[3] as u16;
        if total_length as usize != data.len() {
            return false;
        }
        let checksum = data[10] as u16 * 256 + data[11] as u16;
        if let Some(n) = Self::ipv4_checksum(&data[0..(ihl * 4) as usize]) {
            if n != checksum {
                return false;
            }
        } else {
            return false;
        }
        true
    }
    fn check_ipv6(data: &[u8]) -> bool {
        if data.len() < 40 {
            return false;
        }
        let version = data[0] >> 4;
        if version != 6 {
            return false;
        }
        true
    }
    fn ipv4_checksum(data: &[u8]) -> Option<u16> {
        if data.len() % 2 != 0 || data.len() < 20 {
            return None;
        }
        let mut sum: u32 = 0;
        for i in (0..data.len()).step_by(2) {
            if i == 10 {
                continue;
            }
            let word = ((data[i] as u16) << 8) + data[i + 1] as u16;
            sum += word as u32;
        }
        return Some(((sum >> 16) + (sum & 0xFFFF)) as u16);
    }
    fn check_tcp(data: &[u8], source: u32, destination: u32) -> bool {
        if data.len() < 20 {
            return false;
        }
        if (data[12] >> 4) * 4 > data.len() as u8 || (data[12] >> 4) * 4 < 20 {
            return false;
        }
        let checksum = ((data[16] as u16) << 8) + data[17] as u16;
        if let Some(n) = Self::tcp_checksum(data, source, destination) {
            if n != checksum {
                return false;
            }
        } else {
            return false;
        }
        true
    }
    fn tcp_checksum(data: &[u8], source: u32, destination: u32) -> Option<u16> {
        if data.len() % 2 != 0 || data.len() < 20 {
            return None;
        }
        let mut sum: u32 = 0;
        sum += ((source >> 16) as u16) as u32;
        sum += ((source & 0xFFFF) as u16) as u32;
        sum += ((destination >> 16) as u16) as u32;
        sum += ((destination & 0xFFFF) as u16) as u32;
        sum += 6;
        sum += data.len() as u32;
        for i in (0..data.len()).step_by(2) {
            if i == 16 {
                continue;
            }
            let word = ((data[i] as u16) << 8) + data[i + 1] as u16;
            sum += word as u32;
        }
        return Some(((sum >> 16) + (sum & 0xFFFF)) as u16);
    }
    fn check_udp(data: &[u8], source: u32, destination: u32) -> bool {
        if data.len() < 8 {
            return false;
        }
        let length = ((data[4] as u16) << 8) + data[5] as u16;
        if length as usize != data.len() {
            return false;
        }
        let checksum = ((data[6] as u16) << 8) + data[7] as u16;
        if let Some(n) = Self::udp_checksum(data, source, destination) {
            if n != checksum {
                return false;
            }
        } else {
            return false;
        }
        true
    }
    fn udp_checksum(data: &[u8], source: u32, destination: u32) -> Option<u16> {
        if data.len() % 2 != 0 || data.len() < 8 {
            return None;
        }
        let mut sum: u32 = 0;
        sum += ((source >> 16) as u16) as u32;
        sum += ((source & 0xFFFF) as u16) as u32;
        sum += ((destination >> 16) as u16) as u32;
        sum += ((destination & 0xFFFF) as u16) as u32;
        sum += 17;
        sum += data.len() as u32;
        for i in (0..data.len()).step_by(2) {
            if i == 6 {
                continue;
            }
            let word = ((data[i] as u16) << 8) + data[i + 1] as u16;
            sum += word as u32;
        }
        return Some(((sum >> 16) + (sum & 0xFFFF)) as u16);
    }
}
