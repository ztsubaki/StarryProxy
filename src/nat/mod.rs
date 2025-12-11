mod table;

use crate::config;
use crate::nat::table::ICMP_NAT_TABLE;
use crate::packet::IpPacket;
use crate::queue::{PacketQueue, SOCKET_OUT_QUEUE, TUN_OUT_QUEUE};
use crate::queue::{SOCKET_IN_QUEUE, TUN_IN_QUEUE};
use log::{debug, info};
use pnet::packet::MutablePacket;
use pnet::packet::Packet;
use pnet::packet::ipv4::MutableIpv4Packet;
use std::net::Ipv4Addr;
use tokio::time::{Duration, Instant, interval_at};

pub async fn handle() {
    let tun_handler = handle_tun();
    let socket_handler = handle_socket();
    tokio::join!(tun_handler, socket_handler);
}

async fn handle_tun() {
    loop {
        let pkt = TUN_IN_QUEUE.dequeue().await;
        if let IpPacket::Ipv4(ipv4_pack) = pkt {
            if ipv4_pack.get_source() == ipv4_pack.get_destination() {
                continue;
            }
            if ipv4_pack.get_destination().octets()[0] == config::TUN_IP.0
                && ipv4_pack.get_destination().octets()[1] == config::TUN_IP.1
                && ipv4_pack.get_destination().octets()[2] == config::TUN_IP.2
                && (ipv4_pack.get_destination().octets()[3] & 252) == (config::TUN_IP.3 & 252)
            {
                continue;
            }
            match ipv4_pack.get_next_level_protocol() {
                pnet::packet::ip::IpNextHeaderProtocols::Tcp => {
                    tcp(ipv4_pack).await;
                }
                pnet::packet::ip::IpNextHeaderProtocols::Udp => {
                    udp(ipv4_pack).await;
                }
                pnet::packet::ip::IpNextHeaderProtocols::Icmp => {
                    icmp(ipv4_pack).await;
                }
                _ => {}
            }
        } else {
            drop(pkt);
        }
    }
}

async fn handle_socket() {
    loop {
        let pkt = SOCKET_IN_QUEUE.dequeue().await;
        if let IpPacket::Ipv4(ipv4_pack) = pkt {
            if ipv4_pack.get_source() == ipv4_pack.get_destination() {
                continue;
            }
            if (ipv4_pack.get_source().octets()[0] == config::TUN_IP.0
                && ipv4_pack.get_source().octets()[1] == config::TUN_IP.1
                && ipv4_pack.get_source().octets()[2] == config::TUN_IP.2
                && (ipv4_pack.get_source().octets()[3] & 252) == (config::TUN_IP.3 & 252))
                || (ipv4_pack.get_destination().octets()[0] == config::TUN_IP.0
                    && ipv4_pack.get_destination().octets()[1] == config::TUN_IP.1
                    && ipv4_pack.get_destination().octets()[2] == config::TUN_IP.2
                    && (ipv4_pack.get_destination().octets()[3] & 252) == (config::TUN_IP.3 & 252))
            {
                continue;
            }
            match ipv4_pack.get_next_level_protocol() {
                pnet::packet::ip::IpNextHeaderProtocols::Icmp => {
                    icmp(ipv4_pack).await;
                }
                _ => {}
            }
        } else {
            drop(pkt);
        }
    }
}

async fn icmp(pkt: MutableIpv4Packet<'static>) {
    let mut pkt = crate::rule::handle_icmp(pkt);
    if pkt.payload()[0] == 8 {
        let icmp_packet =
            pnet::packet::icmp::echo_request::EchoRequestPacket::new(pkt.payload()).unwrap();
        let mut icmp_nat_table = ICMP_NAT_TABLE.write().await;
        let id = match icmp_nat_table.get_id(
            pkt.get_source().octets().into(),
            icmp_packet.get_identifier(),
        ) {
            Some(id) => id,
            None => {
                let new_id = icmp_nat_table.insert_entry(
                    pkt.get_source().octets().into(),
                    icmp_packet.get_identifier(),
                    pkt.get_destination().octets().into(),
                );
                new_id
            }
        };
        drop(icmp_nat_table);
        let mut new_icmp_packet =
            pnet::packet::icmp::echo_request::MutableEchoRequestPacket::new(pkt.payload_mut())
                .unwrap();
        new_icmp_packet.set_identifier(id);
        let checksum = pnet::packet::icmp::checksum(
            &pnet::packet::icmp::IcmpPacket::new(new_icmp_packet.packet()).unwrap(),
        );
        new_icmp_packet.set_checksum(checksum);
        SOCKET_OUT_QUEUE.enqueue(IpPacket::Ipv4(pkt)).await;
    } else if pkt.payload()[0] == 0 {
        let icmp_packet =
            pnet::packet::icmp::echo_reply::EchoReplyPacket::new(pkt.payload()).unwrap();
        match ICMP_NAT_TABLE
            .write()
            .await
            .get_entry(icmp_packet.get_identifier())
        {
            Some(entry) => {
                pkt.set_destination(Ipv4Addr::new(
                    entry.src_ip.0,
                    entry.src_ip.1,
                    entry.src_ip.2,
                    entry.src_ip.3,
                ));
                let mut new_icmp_packet =
                    pnet::packet::icmp::echo_reply::MutableEchoReplyPacket::new(pkt.payload_mut())
                        .unwrap();
                new_icmp_packet.set_identifier(entry.src_port);
                let checksum = pnet::packet::icmp::checksum(
                    &pnet::packet::icmp::IcmpPacket::new(new_icmp_packet.packet()).unwrap(),
                );
                new_icmp_packet.set_checksum(checksum);
                TUN_OUT_QUEUE.enqueue(IpPacket::Ipv4(pkt)).await
            }
            None => {
                return;
            }
        }
    }
}

async fn tcp(pkt: MutableIpv4Packet<'static>) {}

async fn udp(pkt: MutableIpv4Packet<'static>) {}
