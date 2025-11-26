use crate::config::BUFFER_SIZE;
use crate::interface::InterfaceDevice;
use crate::packet::IpPacket;
use ::tun::AsyncDevice;
use pnet::packet::Packet;
use std::cell::RefCell;
use std::sync::Mutex;

pub struct TunDevice {
    dev: Mutex<AsyncDevice>,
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
                dev: Mutex::new(dev),
                buffer: RefCell::new([0u8; BUFFER_SIZE]),
            }),
            Err(e) => Err(e.to_string()),
        }
    }
}

impl InterfaceDevice for TunDevice {
    async fn recv(&self) -> std::io::Result<IpPacket> {
        let nbytes = self
            .dev
            .lock()
            .unwrap()
            .recv(self.buffer.borrow_mut().as_mut_slice())
            .await?;
        Ok(IpPacket::from_ip(&self.buffer.borrow()[..nbytes]))
    }

    async fn send(&self, buffer: &IpPacket) -> std::io::Result<usize> {
        let bytes = match buffer {
            IpPacket::Ipv4(ipv4_pack) => ipv4_pack.packet(),
            IpPacket::Ipv6(ipv6_pack) => ipv6_pack.packet(),
            IpPacket::Other(raw_data) => raw_data.as_slice(),
        };
        let nbytes = self.dev.lock().unwrap().send(bytes).await?;
        Ok(nbytes)
    }
}
