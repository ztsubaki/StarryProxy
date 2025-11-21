mod config;
mod l3;
mod l4;
mod tun;
mod interface;
mod physical;
mod packet;
use libc::IFF_LOOPBACK;
use log::debug;
use tokio::join;
use tun::TunDevice;
use physical::PhysicalDevice;

#[tokio::main]
async fn main() {
    env_logger::init();
    debug!("\n{}", config::CONFIG.to_string());
    let tun_dev = match TunDevice::new((10, 0, 0, 1), (255, 255, 255, 252)) {
        Ok(dev) => dev,
        Err(e) => {
            panic!("failed to create tun device: {}", e);
        }
    };
    PhysicalDevice::list_interfaces().iter().for_each(|iface| {
        debug!("found interface: {} - {:?} - {:x}", iface.name, iface.mac, iface.flags);
        iface.ips.iter().for_each(|ip| {
            debug!("  ip: {}", ip);
        });
    });
    let physical_device = PhysicalDevice::new("wlp2s0").unwrap();
//    let physical_interface = interface::Interface::<PhysicalDevice>::from_physical(physical_device);
//    let tun_interface = interface::Interface::<TunDevice>::from_tun(tun_dev);
//    join!(
//        tun_interface.handle(&physical_interface),
//        physical_interface.handle(&tun_interface)
//    );
    loop{
        let packet = physical_device.recv_packet().await.unwrap();
        match packet {
            crate::packet::IpPacket::Ipv4(ipv4_pack) => {
                debug!(
                    "ipv4 packet: {:?} -> {:?}",
                    ipv4_pack.get_source(),
                    ipv4_pack.get_destination(),
                );
            },
            crate::packet::IpPacket::Ipv6(_ipv6_pack) => {
                debug!("ipv6 packet: {:?} -> {:?}",
                    _ipv6_pack.get_source(),
                    _ipv6_pack.get_destination(),
                );
            },
            crate::packet::IpPacket::Other(raw_data) => {
                debug!("raw packet received, len={}", raw_data);
            }
        }
    }
}
