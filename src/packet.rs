use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::Packet;


pub enum IpPacket {
    Ipv4(Ipv4Packet<'static>),
    Ipv6(Ipv6Packet<'static>),
    Other(Vec<u8>),
}

impl IpPacket {
    pub fn from_ethernet(data: &[u8]) -> Option<IpPacket> {
        if let Some(ethernet_packet) = pnet::packet::ethernet::EthernetPacket::new(data) {
            match ethernet_packet.get_ethertype() {
                pnet::packet::ethernet::EtherTypes::Ipv4 => {
                    if let Some(ipv4_packet) = Ipv4Packet::owned(ethernet_packet.payload().to_vec()) {
                        return Some(IpPacket::Ipv4(ipv4_packet));
                    }else{
                        return Some(IpPacket::Other(Vec::from(ethernet_packet.payload())));
                    }
                }
                pnet::packet::ethernet::EtherTypes::Ipv6 => {
                    if let Some(ipv6_packet) = Ipv6Packet::owned(ethernet_packet.payload().to_vec()) {
                        return Some(IpPacket::Ipv6(ipv6_packet));
                    }else{
                        return Some(IpPacket::Other(Vec::from(ethernet_packet.payload())));
                    }
                }
                _ => return Some(IpPacket::Other(Vec::from(ethernet_packet.payload()))),
            }
        }
        None
    }
    pub fn from_ip(data: &[u8]) -> IpPacket {
        if let Some(ipv4_packet) = Ipv4Packet::owned(data.to_vec()) {
            IpPacket::Ipv4(ipv4_packet)
        } else if let Some(ipv6_packet) = Ipv6Packet::owned(data.to_vec()) {
            IpPacket::Ipv6(ipv6_packet)
        } else {
            IpPacket::Other(data.to_vec())
        }
    }
}
