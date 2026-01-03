mod table;

use crate::config;
pub use crate::nat::table::NatEntry;
pub use crate::nat::table::{ICMP_NAT_TABLE, TCP_NAT_TABLE, UDP_NAT_TABLE};
use crate::packet::{Packet, PacketType};
use crate::queue::{PacketQueue, SOCKET_OUT_QUEUE, TUN_OUT_QUEUE};
use crate::queue::{SOCKET_IN_QUEUE, TUN_IN_QUEUE};
use crate::rule::{self, Action};
use log::{debug, warn};

pub async fn handle() {
    let tun_handler = handle_device(&TUN_IN_QUEUE);
    let socket_handler = handle_device(&SOCKET_IN_QUEUE);
    tokio::join!(tun_handler, socket_handler);
}

async fn handle_device(queue: &PacketQueue) {
    loop {
        let pkt = queue.dequeue().await;
        match pkt.get_type() {
            PacketType::IcmpInput => {
                handle_icmp_input(pkt).await;
            }
            PacketType::IcmpOutput => {
                handle_icmp_output(pkt).await;
            }
            PacketType::TcpInput => {
                handle_tcp_input(pkt).await;
            }
            PacketType::TcpOutput => {
                handle_tcp_output(pkt).await;
            }
            PacketType::UdpInput => {
                handle_udp_input(pkt).await;
            }
            PacketType::UdpOutput => {
                handle_udp_output(pkt).await;
            }
            PacketType::Other => {
                unreachable!()
            }
        }
    }
}

async fn handle_icmp_input(mut pkt: Packet) {
    assert!(pkt.is_icmp_echo_reply());
    match ICMP_NAT_TABLE
        .write()
        .await
        .get_entry(pkt.get_origin_source().unwrap().1)
    {
        Some(entry) => {
            pkt.set_destination(entry.src_ip, entry.src_port);
            TUN_OUT_QUEUE.enqueue(pkt).await
        }
        None => {
            return;
        }
    }
}

async fn handle_icmp_output(mut pkt: Packet) {
    assert!(pkt.is_icmp_echo_request());
    let dst = pkt.get_origin_destination().unwrap();
    let src = pkt.get_origin_source().unwrap();
    let mut icmp_nat_table = ICMP_NAT_TABLE.write().await;
    let id = match icmp_nat_table.get_id(src.0, src.1) {
        Some(id) => {
            icmp_nat_table.update_entry(id, pkt.get_origin_destination().unwrap().0, id);
            id
        }
        None => {
            let new_id = icmp_nat_table.insert_entry(src.0, src.1, dst.0, src.1);
            new_id
        }
    };
    drop(icmp_nat_table);
    pkt.set_destination(dst.0, id);
    rule::handle_icmp(&mut pkt);
    if let Action::Pass = pkt.get_action() {
        SOCKET_OUT_QUEUE.enqueue(pkt).await;
    }
}

async fn handle_tcp_input(mut pkt: Packet) {
    let tcp_nat_table = TCP_NAT_TABLE.read().await;
    match tcp_nat_table.get_entry(pkt.get_origin_destination().unwrap().1) {
        Some(entry) => {
            pkt.set_destination(entry.src_ip, entry.src_port);
            pkt.set_source(entry.dst_ip, entry.dst_port);
            drop(tcp_nat_table);
            TUN_OUT_QUEUE.enqueue(pkt).await;
        }
        None => {
            drop(tcp_nat_table);
            warn!("No TCP NAT entry found for incoming packet, dropping");
            return;
        }
    }
}

async fn handle_tcp_output(mut pkt: Packet) {
    let mut tcp_nat_table = TCP_NAT_TABLE.write().await;
    let dst = pkt.get_origin_destination().unwrap();
    let src = pkt.get_origin_source().unwrap();
    let port = match tcp_nat_table.get_port(src.0, src.1) {
        Some(port) => port,
        None => {
            let new_port = tcp_nat_table.insert_entry(src.0, src.1, dst.0, dst.1);
            new_port
        }
    };
    drop(tcp_nat_table);
    pkt.set_destination(
        (
            config::TUN_IP.0,
            config::TUN_IP.1,
            config::TUN_IP.2,
            (config::TUN_IP.3 & 0xFC) + 2,
        ),
        config::CONFIG.listeners[0].port,
    );
    pkt.set_source(
        (
            config::TUN_IP.0,
            config::TUN_IP.1,
            config::TUN_IP.2,
            (config::TUN_IP.3 & 0xFC) + 1,
        ),
        port,
    );
    rule::handle_tcp(&mut pkt);
    if let Action::Pass = pkt.get_action() {
        TUN_OUT_QUEUE.enqueue(pkt).await;
    }
}

async fn handle_udp_input(mut pkt: Packet) {
    match UDP_NAT_TABLE
        .write()
        .await
        .get_entry(pkt.get_origin_destination().unwrap().1)
    {
        Some(entry) => {
            pkt.set_destination(entry.src_ip, entry.src_port);
            TUN_OUT_QUEUE.enqueue(pkt).await
        }
        None => {
            return;
        }
    }
}

async fn handle_udp_output(mut pkt: Packet) {
    let dst = pkt.get_origin_destination().unwrap();
    let src = pkt.get_origin_source().unwrap();
    let mut nat_table = UDP_NAT_TABLE.write().await;
    let id = match nat_table.get_id(src.0, src.1) {
        Some(id) => {
            nat_table.update_entry(id, dst.0, dst.1);
            id
        }
        None => {
            let new_id = nat_table.insert_entry(src.0, src.1, dst.0, dst.1);
            new_id
        }
    };
    drop(nat_table);
    pkt.set_source(src.0, id);
    rule::handle_udp(&mut pkt);
    if let Action::Pass = pkt.get_action() {
        let src_ip = match pkt.check_local_ip(dst.0, dst.1) {
            Ok(ip) => ip,
            Err(e) => {
                warn!("Failed to get route for UDP packet {}, dropping", e);
                return;
            }
        };
        pkt.set_source(src_ip, id);
        SOCKET_OUT_QUEUE.enqueue(pkt).await;
    }
}
