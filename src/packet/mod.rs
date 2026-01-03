mod icmp;
mod ipv4;
mod ipv6;
mod tcp;
mod udp;

use crate::rule::Action;
use std::os::unix::io::AsRawFd;
use std::{fmt::Display, io};

impl Display for Packet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.l3_protocol {
            L3Protocol::IPv4 => match self.l4_protocol {
                L4Protocol::TCP => {
                    let mut flags = String::new();
                    if self.is_ack() {
                        flags = format!("{}[ACK]", flags);
                    }
                    if self.is_rst() {
                        flags = format!("{}[RST]", flags);
                    }
                    if self.is_syn() {
                        flags = format!("{}[SYN]", flags);
                    }
                    if self.is_fin() {
                        flags = format!("{}[FIN]", flags);
                    }
                    write!(
                        f,
                        "[IPv4][{}][{}]{} {:?}:{} -> {:?}:{}",
                        self.get_total_length(),
                        self.l4_protocol,
                        flags,
                        self.get_nat_source().unwrap().0,
                        self.get_nat_source().unwrap().1,
                        self.get_nat_destination().unwrap().0,
                        self.get_nat_destination().unwrap().1
                    )
                }
                L4Protocol::UDP => {
                    write!(
                        f,
                        "[IPv4][{}][{}] {:?}:{} -> {:?}:{}",
                        self.l4_protocol,
                        self.get_total_length(),
                        self.get_nat_source().unwrap().0,
                        self.get_nat_source().unwrap().1,
                        self.get_nat_destination().unwrap().0,
                        self.get_nat_destination().unwrap().1
                    )
                }
                L4Protocol::ICMP => {
                    if self.is_icmp_echo_request() {
                        write!(
                            f,
                            "[IPv4][{}][{}][Echo Request][{}] {:?} -> {:?}",
                            self.l4_protocol,
                            self.get_total_length(),
                            self.get_nat_destination().unwrap().1,
                            self.get_nat_source().unwrap().0,
                            self.get_nat_destination().unwrap().0,
                        )
                    } else if self.is_icmp_echo_reply() {
                        write!(
                            f,
                            "[IPv4][{}][{}][Echo Replay][{}] {:?} -> {:?}",
                            self.l4_protocol,
                            self.get_total_length(),
                            self.get_nat_destination().unwrap().1,
                            self.get_nat_source().unwrap().0,
                            self.get_nat_destination().unwrap().0,
                        )
                    } else {
                        write!(
                            f,
                            "[IPv4][{}][{}] {:?} -> {:?}",
                            self.l4_protocol,
                            self.get_total_length(),
                            self.get_nat_source().unwrap().0,
                            self.get_nat_destination().unwrap().0,
                        )
                    }
                }
                _ => {
                    write!(
                        f,
                        "[IPv4][{}][{}] {:?} -> {:?}",
                        self.l4_protocol,
                        self.get_total_length(),
                        self.get_nat_source().unwrap().0,
                        self.get_nat_destination().unwrap().0,
                    )
                }
            },
            L3Protocol::IPv6 => {
                write!(f, "[IPv6][{}]", self.get_total_length())
            }
            L3Protocol::Unknown => {
                write!(f, "[Raw][{}] ", self.get_total_length())
            }
        }
    }
}
#[derive(Clone, Copy)]
pub enum L3Protocol {
    IPv4,
    IPv6,
    Unknown,
}

#[derive(Clone, Copy)]
pub enum L4Protocol {
    TCP,
    UDP,
    ICMP,
    Unknown,
}

impl Display for L4Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            L4Protocol::TCP => write!(f, "TCP"),
            L4Protocol::UDP => write!(f, "UDP"),
            L4Protocol::ICMP => write!(f, "ICMP"),
            L4Protocol::Unknown => write!(f, "Unknown"),
        }
    }
}

#[derive(Clone, Copy)]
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
    data: Vec<u8>,
    pub l3_protocol: L3Protocol,
    pub l4_protocol: L4Protocol,
    packet_type: PacketType,
    origin_source_address: (u8, u8, u8, u8),
    origin_destination_address: (u8, u8, u8, u8),
    origin_source_port: u16,
    origin_destination_port: u16,
    origin_identifier: u16,
    nat_source_address: (u8, u8, u8, u8),
    nat_destination_address: (u8, u8, u8, u8),
    nat_source_port: u16,
    nat_destination_port: u16,
    nat_identifier: u16,
    source_changed: bool,
    destination_changed: bool,
    identifier_changed: bool,
    action: Action,
}

#[allow(unused)]
impl Packet {
    pub fn new_owned(data: Vec<u8>) -> Self {
        let mut l3_protocol = L3Protocol::Unknown;
        let mut l4_protocol = L4Protocol::Unknown;
        let mut source_address = (0u8, 0u8, 0u8, 0u8);
        let mut destination_address = (0u8, 0u8, 0u8, 0u8);
        let mut source_port = 0u16;
        let mut destination_port = 0u16;
        let mut identifier = 0u16;
        if ipv4::check_ipv4(&data) {
            l3_protocol = L3Protocol::IPv4;
        } else if ipv6::check_ipv6(&data) {
            l3_protocol = L3Protocol::IPv6;
        }
        if let L3Protocol::IPv4 = l3_protocol {
            source_address = (data[12], data[13], data[14], data[15]);
            destination_address = (data[16], data[17], data[18], data[19]);
            let header_length = ((data[0] & 0x0F) * 4) as usize;
            let protocol = data[9];
            match protocol {
                6 => {
                    if tcp::check_tcp(&data[header_length..], source_address, destination_address) {
                        l4_protocol = L4Protocol::TCP;
                        source_port =
                            ((data[header_length] as u16) << 8) + data[header_length + 1] as u16;
                        destination_port = ((data[header_length + 2] as u16) << 8)
                            + data[header_length + 3] as u16;
                    }
                }
                17 => {
                    if udp::check_udp(&data[header_length..], source_address, destination_address) {
                        l4_protocol = L4Protocol::UDP;
                        source_port =
                            ((data[header_length] as u16) << 8) + data[header_length + 1] as u16;
                        destination_port = ((data[header_length + 2] as u16) << 8)
                            + data[header_length + 3] as u16;
                    }
                }
                1 => {
                    if icmp::check_icmp(&data[header_length..]) {
                        l4_protocol = L4Protocol::ICMP;
                        identifier = ((data[header_length + 4] as u16) << 8)
                            + data[header_length + 5] as u16;
                    }
                }
                _ => l4_protocol = L4Protocol::Unknown,
            }
        }
        Packet {
            data: data,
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
            action: Action::Drop,
        }
    }
    pub fn new(data: &[u8]) -> Self {
        Self::new_owned(data.to_vec())
    }
    pub fn get_origin_destination(&self) -> Option<((u8, u8, u8, u8), u16)> {
        if let L3Protocol::IPv4 = self.l3_protocol {
        } else {
            return None;
        }
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => Some((
                self.origin_destination_address,
                self.origin_destination_port,
            )),
            L4Protocol::ICMP => Some((self.origin_destination_address, self.origin_identifier)),
            _ => Some((self.origin_destination_address, 0)),
        }
    }
    pub fn get_origin_source(&self) -> Option<((u8, u8, u8, u8), u16)> {
        if let L3Protocol::IPv4 = self.l3_protocol {
        } else {
            return None;
        }
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => {
                Some((self.origin_source_address, self.origin_source_port))
            }
            L4Protocol::ICMP => Some((self.origin_source_address, self.origin_identifier)),
            _ => Some((self.origin_source_address, 0)),
        }
    }
    pub fn get_nat_destination(&self) -> Option<((u8, u8, u8, u8), u16)> {
        if let L3Protocol::IPv4 = self.l3_protocol {
        } else {
            return None;
        }
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => {
                Some((self.nat_destination_address, self.nat_destination_port))
            }
            L4Protocol::ICMP => Some((self.nat_destination_address, self.nat_identifier)),
            _ => Some((self.nat_destination_address, 0)),
        }
    }
    pub fn get_nat_source(&self) -> Option<((u8, u8, u8, u8), u16)> {
        if let L3Protocol::IPv4 = self.l3_protocol {
        } else {
            return None;
        }
        match self.l4_protocol {
            L4Protocol::TCP | L4Protocol::UDP => {
                Some((self.nat_source_address, self.nat_source_port))
            }
            L4Protocol::ICMP => Some((self.nat_source_address, self.nat_identifier)),
            _ => Some((self.nat_source_address, 0)),
        }
    }
    pub fn set_source(&mut self, address: (u8, u8, u8, u8), port: u16) {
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
    pub fn set_destination(&mut self, address: (u8, u8, u8, u8), port: u16) {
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
    pub fn get_data(&self) -> &[u8] {
        &self.data
    }
    fn get_data_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
    pub fn get_payload(&self) -> &[u8] {
        match self.l3_protocol {
            L3Protocol::IPv4 => {
                let ihl = (self.data[0] & 0x0F) * 4;
                &self.data[ihl as usize..]
            }
            L3Protocol::IPv6 => &self.data[40..],
            L3Protocol::Unknown => &self.data,
        }
    }
    fn get_payload_mut(&mut self) -> &mut [u8] {
        match self.l3_protocol {
            L3Protocol::IPv4 => {
                let ihl = (self.data[0] & 0x0F) * 4;
                &mut self.data[ihl as usize..]
            }
            L3Protocol::IPv6 => &mut self.data[40..],
            L3Protocol::Unknown => &mut self.data,
        }
    }
    pub fn is_icmp_echo_request(&self) -> bool {
        if let L4Protocol::ICMP = self.l4_protocol {
            return icmp::is_icmp_echo_request(&self.get_payload());
        }
        false
    }
    pub fn is_icmp_echo_reply(&self) -> bool {
        if let L4Protocol::ICMP = self.l4_protocol {
            return icmp::is_icmp_echo_reply(&self.get_payload());
        }
        false
    }
    pub fn get_ttl(&self) -> u8 {
        match self.l3_protocol {
            L3Protocol::IPv4 => ipv4::get_ttl(&self.data),
            _ => 0,
        }
    }
    pub fn set_ttl(&mut self, ttl: u8) {
        match self.l3_protocol {
            L3Protocol::IPv4 => ipv4::set_ttl(self.get_data_mut(), ttl),
            _ => {}
        }
    }
    pub fn prepare_packet(&mut self) {
        self.apply_nat();
        self.set_ttl(self.get_ttl() - 1);
        match self.l3_protocol {
            L3Protocol::IPv4 => {
                ipv4::prepare_packet(self.get_data_mut());
                match self.l4_protocol {
                    L4Protocol::TCP => {
                        let source = self.nat_source_address;
                        let destination = self.nat_destination_address;
                        tcp::prepare_packet(&mut self.get_payload_mut(), source, destination);
                    }
                    L4Protocol::UDP => {
                        let source = self.nat_source_address;
                        let destination = self.nat_destination_address;
                        udp::prepare_packet(&mut self.get_payload_mut(), source, destination);
                    }
                    L4Protocol::ICMP => {
                        icmp::prepare_packet(&mut self.get_payload_mut());
                    }
                    L4Protocol::Unknown => {}
                }
            }
            _ => {
                unreachable!()
            }
        }
    }
    fn apply_nat(&mut self) {
        match self.l3_protocol {
            L3Protocol::IPv4 => {
                if self.source_changed {
                    let source_ip = self.nat_source_address;
                    ipv4::change_source_ip(self.get_data_mut(), source_ip);
                }
                if self.destination_changed {
                    let destination_ip = self.nat_destination_address;
                    ipv4::change_destination_ip(self.get_data_mut(), destination_ip);
                }
                match self.l4_protocol {
                    L4Protocol::TCP => {
                        if self.source_changed {
                            let source_port = self.nat_source_port;
                            tcp::change_source_port(self.get_payload_mut(), source_port);
                        }
                        if self.destination_changed {
                            let destination_port = self.nat_destination_port;
                            tcp::change_destination_port(
                                &mut self.get_payload_mut(),
                                destination_port,
                            );
                        }
                    }
                    L4Protocol::UDP => {
                        if self.source_changed {
                            let source_port = self.nat_source_port;
                            udp::change_source_port(self.get_payload_mut(), source_port);
                        }
                        if self.destination_changed {
                            let destination_port = self.nat_destination_port;
                            udp::change_destination_port(
                                &mut self.get_payload_mut(),
                                destination_port,
                            );
                        }
                    }
                    L4Protocol::ICMP => {
                        if self.identifier_changed {
                            let identifier = self.nat_identifier;
                            icmp::change_identifier(self.get_payload_mut(), identifier);
                        }
                    }
                    L4Protocol::Unknown => {
                        unreachable!()
                    }
                }
            }
            _ => {
                unreachable!()
            }
        }
    }
    pub fn get_header_length(&self) -> usize {
        match self.l3_protocol {
            L3Protocol::IPv4 => ipv4::get_header_length(&self.data),
            L3Protocol::IPv6 => 40,
            L3Protocol::Unknown => 0,
        }
    }
    pub fn get_total_length(&self) -> usize {
        self.data.len()
    }
    pub fn is_ack(&self) -> bool {
        match self.l4_protocol {
            L4Protocol::TCP => tcp::get_flags(self.get_payload()) & tcp::ACK != 0,
            _ => false,
        }
    }
    pub fn is_syn(&self) -> bool {
        match self.l4_protocol {
            L4Protocol::TCP => tcp::get_flags(self.get_payload()) & tcp::SYN != 0,
            _ => false,
        }
    }
    pub fn is_fin(&self) -> bool {
        match self.l4_protocol {
            L4Protocol::TCP => tcp::get_flags(self.get_payload()) & tcp::FIN != 0,
            _ => false,
        }
    }
    pub fn is_rst(&self) -> bool {
        match self.l4_protocol {
            L4Protocol::TCP => tcp::get_flags(self.get_payload()) & tcp::RST != 0,
            _ => false,
        }
    }
    pub fn get_type(&self) -> PacketType {
        self.packet_type
    }
    pub fn set_action(&mut self, action: Action) {
        self.action = action;
    }
    pub fn get_action(&self) -> Action {
        self.action
    }
    pub fn check_local_ip(
        &self,
        dst_ip: (u8, u8, u8, u8),
        dst_port: u16,
    ) -> io::Result<(u8, u8, u8, u8)> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::ICMPV4),
        )?;
        let fd = socket.as_raw_fd();
        let fwmark: u32 = 0x7F;
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &fwmark as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        socket.connect(&socket2::SockAddr::from(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(dst_ip.0, dst_ip.1, dst_ip.2, dst_ip.3),
            dst_port,
        )))?;
        match socket.local_addr()?.as_socket_ipv4() {
            Some(addr) => {
                let ip = addr.ip().octets();
                return Ok((ip[0], ip[1], ip[2], ip[3]));
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "Failed to get local address",
                ));
            }
        }
    }
}
