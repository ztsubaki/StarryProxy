mod config;
mod tun;
mod interface;
mod packet;
mod raw_socket;
use log::debug;
use tun::TunDevice;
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
    let raw_device = raw_socket::RawSocketDevice::new().unwrap();
    let tun_inf = interface::Interface::<TunDevice>::from_tun(tun_dev);
    let raw_inf = interface::Interface::<raw_socket::RawSocketDevice>::from_raw_socket(raw_device);
    let tun_handle = tun_inf.handle(&raw_inf);
    let raw_handle = raw_inf.handle(&tun_inf);
    join!(raw_handle, tun_handle);
}
