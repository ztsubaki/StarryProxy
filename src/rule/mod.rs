use crate::packet::Packet;
use log::info;

pub fn handle_icmp(pkt: Packet) -> Packet {
    info!(
        "[ICMP] {:?} -> {:?} PASS",
        pkt.get_origin_source(),
        pkt.get_origin_destination()
    );
    // TODO: Implement ICMP handling logic here
    pkt
}
