mod config;
mod l3;
mod l4;
mod raw_socket;
mod tun;
mod interface;
use log::debug;
use tokio::join;
use tun::TunDevice;

use crate::raw_socket::RawSocket;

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
    let socket = raw_socket::RawSocket::new("");
    let tun_interface = interface::Interface::<TunDevice>::from_tun(tun_dev);
    let raw_socket_interface = interface::Interface::<RawSocket>::from_raw_socket(socket);
    join!(
        tun_interface.handle(),
        raw_socket_interface.handle()
    );
}
