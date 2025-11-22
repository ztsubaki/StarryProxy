mod config;
mod tun;
mod interface;
mod physical;
mod packet;
use log::debug;
use tun::TunDevice;
use physical::PhysicalDevice;
use tokio::join;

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
    let tun_inf = interface::Interface::<TunDevice>::from_tun(tun_dev);
    let phys_inf = interface::Interface::<PhysicalDevice>::from_physical(physical_device);
    let tun_handle = tun_inf.handle(&phys_inf);
    let physical_handle = phys_inf.handle(&tun_inf);
    join!(tun_handle, physical_handle);
}
