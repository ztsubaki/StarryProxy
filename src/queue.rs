use crate::packet::IpPacket;
use lazy_static::lazy_static;
use std::sync::Arc;
use tokio::sync::{RwLock, mpsc};

pub struct PacketQueue {
    tx: mpsc::UnboundedSender<IpPacket>,
    rx: RwLock<mpsc::UnboundedReceiver<IpPacket>>,
}

impl PacketQueue {
    fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        PacketQueue {
            tx,
            rx: RwLock::new(rx),
        }
    }

    pub async fn enqueue(&self, packet: IpPacket) {
        self.tx.send(packet).unwrap();
    }

    pub async fn dequeue(&self) -> IpPacket {
        self.rx.write().await.recv().await.unwrap()
    }
}

lazy_static! {
    pub static ref TUN_IN_QUEUE: Arc<PacketQueue> = Arc::new(PacketQueue::new());
    pub static ref TUN_OUT_QUEUE: Arc<PacketQueue> = Arc::new(PacketQueue::new());
    pub static ref SOCKET_IN_QUEUE: Arc<PacketQueue> = Arc::new(PacketQueue::new());
    pub static ref SOCKET_OUT_QUEUE: Arc<PacketQueue> = Arc::new(PacketQueue::new());
}
