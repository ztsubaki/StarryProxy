use crate::packet::Packet;
use log::info;

#[derive(Copy, Clone)]
pub enum Action {
    Pass,
    Drop,
}

pub fn handle_icmp(pkt: &mut Packet) {
    pkt.set_action(Action::Pass);
    info!(
        "[ICMP] {:?} -> {:?} PASS",
        pkt.get_origin_source().unwrap().0,
        pkt.get_origin_destination().unwrap().0
    );
    // TODO: Implement ICMP handling logic here
}

pub fn handle_tcp(pkt: &mut Packet) {
    pkt.set_action(Action::Pass);
    //    info!(
    //        "[TCP] {:?}:{:?} -> {:?}:{:?} PASS {}",
    //        pkt.get_origin_source().unwrap().0,
    //        pkt.get_origin_source().unwrap().1,
    //        pkt.get_origin_destination().unwrap().0,
    //        pkt.get_origin_destination().unwrap().1,
    //        pkt.get_nat_source().unwrap().1
    //    );
}

pub fn handle_tcp_connection(entry: &crate::nat::NatEntry) -> Action {
    info!(
        "[TCP] {:?}:{:?} -> {:?}:{:?} PASS",
        entry.src_ip, entry.src_port, entry.dst_ip, entry.dst_port
    );
    return Action::Pass;
}
pub fn handle_udp(pkt: &mut Packet) {
    pkt.set_action(Action::Pass);
    info!(
        "[UDP] {:?}:{:?} -> {:?}:{:?} PASS",
        pkt.get_origin_source().unwrap().0,
        pkt.get_origin_source().unwrap().1,
        pkt.get_origin_destination().unwrap().0,
        pkt.get_origin_destination().unwrap().1
    );
}
