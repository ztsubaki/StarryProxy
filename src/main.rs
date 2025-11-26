mod config;
mod interface;
mod packet;
mod queue;
mod raw_socket;
mod tun;
mod nat;
mod rule;
use log::debug;
use tokio::join;

use crate::queue::{SOCKET_IN_QUEUE, SOCKET_OUT_QUEUE, TUN_IN_QUEUE, TUN_OUT_QUEUE};

#[tokio::main]
async fn main() {
    env_logger::init();
    debug!("\n{}", config::CONFIG.to_string());
    let tun_inf = interface::new_tun((10, 0, 0, 2), (255, 255, 255, 0));
    let raw_inf = interface::new_raw_socket();
    let tun_handle = tun_inf.handle(TUN_IN_QUEUE.clone(), TUN_OUT_QUEUE.clone());
    let raw_handle = raw_inf.handle(SOCKET_IN_QUEUE.clone(), SOCKET_OUT_QUEUE.clone());
    let nat_handle = nat::handle();
    join!(raw_handle, tun_handle, nat_handle);
}
