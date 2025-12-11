use crate::config::BUFFER_SIZE;
use crate::interface::InterfaceDevice;
use crate::packet::IpPacket;
use ::tun::AsyncDevice;
use pnet::packet::Packet;
use std::cell::RefCell;
use tokio::sync::Mutex;

pub struct TunDevice {
    rx_mutex: Mutex<()>,
    tx_mutex: Mutex<()>,
    dev: AsyncDevice,
    buffer: RefCell<[u8; BUFFER_SIZE]>,
}

impl TunDevice {
    pub fn new(addr: (u8, u8, u8, u8), mask: (u8, u8, u8, u8)) -> Result<Self, String> {
        let mut config = ::tun::Configuration::default();
        config.address(addr).netmask(mask).tun_name("starry").up();

        #[cfg(target_os = "linux")]
        config.platform_config(|config| {
            config.ensure_root_privileges(true);
        });
        match tun::create_as_async(&config) {
            Ok(dev) => Ok(TunDevice {
                rx_mutex: Mutex::new(()),
                tx_mutex: Mutex::new(()),
                dev: dev,
                buffer: RefCell::new([0u8; BUFFER_SIZE]),
            }),
            Err(e) => Err(e.to_string()),
        }
    }
}

impl InterfaceDevice for TunDevice {
    async fn recv(&self) -> std::io::Result<IpPacket> {
        let rx_guard = self.rx_mutex.lock().await;
        let nbytes = self
            .dev
            .recv(self.buffer.borrow_mut().as_mut_slice())
            .await?;
        drop(rx_guard);
        Ok(IpPacket::from_ip(&self.buffer.borrow()[..nbytes]))
    }

    async fn send(&self, buffer: &IpPacket) -> std::io::Result<usize> {
        let bytes = match buffer {
            IpPacket::Ipv4(ipv4_pack) => ipv4_pack.packet(),
            IpPacket::Ipv6(ipv6_pack) => ipv6_pack.packet(),
            IpPacket::Other(raw_data) => raw_data.as_slice(),
        };
        let tx_guard = self.tx_mutex.lock().await;
        let nbytes = self.dev.send(bytes).await?;
        drop(tx_guard);
        Ok(nbytes)
    }
}
