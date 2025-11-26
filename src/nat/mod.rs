use crate::queue::PacketQueue;
use log::info;
use std::sync::Arc;
use crate::queue::{SOCKET_IN_QUEUE, TUN_IN_QUEUE};

pub async fn handle() {
    let rx_handler = handle_rx(SOCKET_IN_QUEUE.clone());
    let tx_handler = handle_tx(TUN_IN_QUEUE.clone());
    tokio::join!(rx_handler, tx_handler);
}

async fn handle_rx(in_queue: Arc<PacketQueue>) {
    loop {
        let packet = in_queue.dequeue().await;
        info!("[RX]{}", packet);
    }
}

async fn handle_tx(in_queue: Arc<PacketQueue>) {
    loop {
        let packet = in_queue.dequeue().await;
        info!("[TX]{}", packet);
    }
}
