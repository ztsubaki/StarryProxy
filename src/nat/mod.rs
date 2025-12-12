mod table;

use crate::nat::table::ICMP_NAT_TABLE;
use crate::packet::{Packet, PacketType};
use crate::queue::{PacketQueue, SOCKET_OUT_QUEUE, TUN_OUT_QUEUE};
use crate::queue::{SOCKET_IN_QUEUE, TUN_IN_QUEUE};
use crate::rule;
use log::debug;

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
    debug!("[ICMP INPUT]{}", pkt);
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
    debug!("[ICMP OUTPUT]{}", pkt);
    let mut icmp_nat_table = ICMP_NAT_TABLE.write().await;
    let dst = pkt.get_origin_destination().unwrap();
    let src = pkt.get_origin_source().unwrap();
    let id = match icmp_nat_table.get_id(src.0, src.1) {
        Some(id) => {
            icmp_nat_table.update_entry(id, pkt.get_origin_destination().unwrap().0);
            id
        }
        None => {
            let new_id = icmp_nat_table.insert_entry(src.0, src.1, dst.0);
            new_id
        }
    };
    drop(icmp_nat_table);
    rule::handle_icmp(&pkt);
    pkt.set_destination(dst.0, id);
    SOCKET_OUT_QUEUE.enqueue(pkt).await;
}

#[allow(unused)]
async fn handle_tcp_input(pkt: Packet) {}

#[allow(unused)]
async fn handle_tcp_output(pkt: Packet) {}

#[allow(unused)]
async fn handle_udp_input(pkt: Packet) {}

#[allow(unused)]
async fn handle_udp_output(pkt: Packet) {}
