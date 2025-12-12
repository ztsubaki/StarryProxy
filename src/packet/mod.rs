mod icmp;
mod ipv4;
mod ipv6;
mod tcp;
mod udp;

use tokio::sync::RwLock;

/*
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
*/
pub enum L3Protocol {
    IPv4,
    IPv6,
    Unknown,
}

pub enum L4Protocol {
    TCP,
    UDP,
    ICMP,
    Unknown,
}

pub enum PacketType {
    IcmpOutput,
    IcmpInput,
    TcpOutput,
    TcpInput,
    UdpOutput,
    UdpInput,
    Other,
}

pub struct Packet {
    data: RwLock<Vec<u8>>,
    pub l3_protocol: L3Protocol,
    pub l4_protocol: L4Protocol,
    packet_type: PacketType,
    origin_source_address: u32,
    origin_destination_address: u32,
    origin_source_port: u16,
    origin_destination_port: u16,
    origin_identifier: u16,
    nat_source_address: u32,
    nat_destination_address: u32,
    nat_source_port: u16,
    nat_destination_port: u16,
    nat_identifier: u16,
    source_changed: bool,
    destination_changed: bool,
    identifier_changed: bool,
}

#[allow(unused)]
impl Packet {
    pub fn new_owned(data: Vec<u8>) -> Self {
        let mut l3_protocol = L3Protocol::Unknown;
        let mut l4_protocol = L4Protocol::Unknown;
        let mut source_address = 0u32;
        let mut destination_address = 0u32;
        let mut source_port = 0u16;
        let mut destination_port = 0u16;
        let mut identifier = 0u16;
        if ipv4::check_ipv4(&data) {
            l3_protocol = L3Protocol::IPv4;
        } else if ipv6::check_ipv6(&data) {
            l3_protocol = L3Protocol::IPv6;
        }
        if let L3Protocol::IPv4 = l3_protocol {
            source_address = ((data[12] as u32) << 24)
                + ((data[13] as u32) << 16)
                + ((data[14] as u32) << 8)
                + data[15] as u32;
            destination_address = ((data[16] as u32) << 24)
                + ((data[17] as u32) << 16)
                + ((data[18] as u32) << 8)
                + data[19] as u32;
            let header_length = ((data[0] & 0x0F) * 4) as usize;
            let protocol = data[9];
            match protocol {
                6 => {
                    if tcp::check_tcp(&data[header_length..], source_address, destination_address) {
                        l4_protocol = L4Protocol::TCP;
                        source_port =
                            (data[header_length] as u16) << 8 + data[header_length + 1] as u16;
                        destination_port =
                            (data[header_length + 2] as u16) << 8 + data[header_length + 3] as u16;
                    }
                }
                17 => {
                    if udp::check_udp(&data[header_length..], source_address, destination_address) {
                        l4_protocol = L4Protocol::UDP;
                        source_port =
                            (data[header_length] as u16) << 8 + data[header_length + 1] as u16;
                        destination_port =
                            (data[header_length + 2] as u16) << 8 + data[header_length + 3] as u16;
                    }
                }
                1 => {
                    if icmp::check_icmp(&data[header_length..]) {
                        l4_protocol = L4Protocol::ICMP;
                        identifier =
                            (data[header_length + 4] as u16) << 8 + data[header_length + 5] as u16;
                    }
                }
                _ => l4_protocol = L4Protocol::Unknown,
            }
        }
        Packet {
            data: RwLock::new(data),
            l3_protocol,
            l4_protocol,
            packet_type: PacketType::Other,
            origin_source_address: source_address,
            origin_destination_address: destination_address,
            origin_source_port: source_port,
            origin_destination_port: destination_port,
            origin_identifier: identifier,
            nat_source_address: source_address,
            nat_destination_address: destination_address,
            nat_source_port: source_port,
            nat_destination_port: destination_port,
            nat_identifier: identifier,
            source_changed: false,
            destination_changed: false,
            identifier_changed: false,
        }
    }
    pub fn new(data: &[u8]) -> Self {
        Self::new_owned(data.to_vec())
    }
    pub fn get_origin_destination(&self) -> Option<(u32, u16)> {
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => Some((
                self.origin_destination_address,
                self.origin_destination_port,
            )),
            L4Protocol::ICMP => Some((self.origin_destination_address, self.origin_identifier)),
            _ => None,
        }
    }
    pub fn get_origin_source(&self) -> Option<(u32, u16)> {
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => {
                Some((self.origin_source_address, self.origin_source_port))
            }
            L4Protocol::ICMP => Some((self.origin_source_address, self.origin_identifier)),
            _ => None,
        }
    }
    pub fn get_nat_destination(&self) -> Option<(u32, u16)> {
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => {
                Some((self.nat_destination_address, self.nat_destination_port))
            }
            L4Protocol::ICMP => Some((self.nat_destination_address, self.nat_identifier)),
            _ => None,
        }
    }
    pub fn get_nat_source(&self) -> Option<(u32, u16)> {
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => {
                Some((self.nat_source_address, self.nat_source_port))
            }
            L4Protocol::ICMP => Some((self.nat_source_address, self.nat_identifier)),
            _ => None,
        }
    }
    pub fn set_source(&mut self, address: u32, port: u16) {
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => {
                self.nat_source_address = address;
                self.nat_source_port = port;
                self.source_changed = true;
            }
            L4Protocol::ICMP => {
                self.nat_source_address = address;
                self.nat_identifier = port;
                self.source_changed = true;
                self.identifier_changed = true;
            }
            L4Protocol::Unknown => {}
        }
    }
    pub fn set_destination(&mut self, address: u32, port: u16) {
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => {
                self.nat_destination_address = address;
                self.nat_destination_port = port;
                self.destination_changed = true;
            }
            L4Protocol::ICMP => {
                self.nat_destination_address = address;
                self.nat_identifier = port;
                self.destination_changed = true;
                self.identifier_changed = true;
            }
            L4Protocol::Unknown => {}
        }
    }
    pub fn set_type(&mut self, packet_type: PacketType) {
        self.packet_type = packet_type;
    }
}
