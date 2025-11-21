use ::tun::AsyncDevice;
use crate::interface::{InterfaceDevice};
use crate::packet::IpPacket;

pub struct TunDevice {
    dev: AsyncDevice,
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
                dev,
            }),
            Err(e) => Err(e.to_string()),
        }
    }

    pub async fn get_packget(&self) -> std::io::Result<IpPacket> {
        let mut buffer = vec![0u8; 2048];
        let nbytes = self.dev.recv(buffer.as_mut_slice()).await?;
        Ok(IpPacket::from_ip(&buffer[..nbytes]))
    }
}

impl InterfaceDevice for TunDevice {
    async fn recv(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.dev.recv(buffer).await
    }

    async fn send(&self, buffer: &[u8]) -> std::io::Result<usize> {
        self.dev.send(buffer).await
    }
}
