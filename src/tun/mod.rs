use ::tun::AsyncDevice;
use crate::interface::InterfaceDevice;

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
}

impl InterfaceDevice for TunDevice {
    async fn recv(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.dev.recv(buffer).await
    }

    async fn send(&self, buffer: &[u8]) -> std::io::Result<usize> {
        self.dev.send(buffer).await
    }
}
