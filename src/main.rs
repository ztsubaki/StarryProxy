mod config;
mod forwarding;
mod interface;
mod nat;
mod packet;
mod queue;
mod raw_socket;
mod rule;
mod tun;
mod utils;
use log::debug;
use tokio::join;

use crate::{
    config::TUN_IP,
    queue::{SOCKET_IN_QUEUE, SOCKET_OUT_QUEUE, TUN_IN_QUEUE, TUN_OUT_QUEUE},
};

#[tokio::main]
async fn main() {
    env_logger::init();
    //    console_subscriber::init();
    debug!("\n{}", config::CONFIG.to_string());
    let tun_inf = interface::new_tun(
        (TUN_IP.0, TUN_IP.1, TUN_IP.2, (TUN_IP.3 & 252) + 2),
        (255, 255, 255, 252),
    );
    let raw_inf = interface::new_raw_socket();
    let tun_handle = tun_inf.handle(TUN_IN_QUEUE.clone(), TUN_OUT_QUEUE.clone());
    let raw_handle = raw_inf.handle(SOCKET_IN_QUEUE.clone(), SOCKET_OUT_QUEUE.clone());
    let nat_handle = nat::handle();
    let forward_handle = forwarding::forward();
    join!(raw_handle, tun_handle, nat_handle, forward_handle);
}
