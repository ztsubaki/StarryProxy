use log::info;
use pnet::packet::ipv4::MutableIpv4Packet;

pub fn handle_icmp(pkt: MutableIpv4Packet<'static>) -> MutableIpv4Packet<'static> {
    info!(
        "[ICMP] {} -> {} PASS",
        pkt.get_source(),
        pkt.get_destination()
    );
    // TODO: Implement ICMP handling logic here
    pkt
}
