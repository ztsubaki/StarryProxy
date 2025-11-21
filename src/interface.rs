use crate::l3;
use crate::physical::PhysicalDevice;
use libc::newlocale;
use log::warn;
use log::info;
use pnet::packet::Packet;
use std::cell::RefCell;
use std::io;
use crate::tun::TunDevice;

pub trait InterfaceDevice {
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize>;
    async fn send(&self, buffer: & [u8]) -> io::Result<usize>;
}

enum InterfaceType {
    Tun,
    RawSocket,
    Physical,
}

pub struct Interface<T: InterfaceDevice> {
    dev: T,
    kind: InterfaceType,
    buff: RefCell<[u8; 2048]>,
}

impl<T: InterfaceDevice> Interface<T> {
    pub async fn get_datapack(&self) -> Result<l3::L3Datapack, String> {
        let mut buff = self.buff.borrow_mut();
        match self.dev.recv(buff.as_mut_slice()).await {
            Ok(amount) => Ok(l3::L3Datapack::from_bytes(&buff[..amount])),
            Err(e) => Err(format!("tun read error: {}", e)),
        }
    }
 
    pub async fn handle<S: InterfaceDevice>(&self,target: &Interface<S>) {
        loop {
            match self.get_datapack().await {
                Ok(datapack) => {match datapack {
                    l3::L3Datapack::Ipv4(ipv4_pack) => {
                        info!(
                            "ipv4 packet: src_addr={:?}, dst_addr={:?}, protocol={}, ttl={}, payload_len={}",
                            ipv4_pack.src_addr,
                            ipv4_pack.dst_addr,
                            ipv4_pack.protocol,
                            ipv4_pack.ttl,
                            ipv4_pack.total_length - (ipv4_pack.ihl as u16)
                        );
                        let mut buff = vec![0u8; ipv4_pack.total_length as usize];
                        ipv4_pack.to_bytes(&mut buff);
                        info!("{:x?}", &buff[..]);
                        target.dev.send(&buff).await.unwrap();
                    },
                    l3::L3Datapack::Ipv6(_ipv6_pack) => {
                        info!("ipv6 packet received");
                    },
                    l3::L3Datapack::Raw(raw_data) => {
                        info!("raw packet received, len={}", raw_data.len());
                    }
                }
                
            }
                Err(e) => {
                    warn!("{}", e);
                }
            }
        }
    }
    pub fn from_tun(dev: TunDevice) -> Interface<TunDevice> {
        Interface {
            dev,
            kind: InterfaceType::Tun,
            buff: RefCell::new([0u8; 2048]),
        }
    }
    pub fn from_physical(dev: PhysicalDevice) -> Interface<PhysicalDevice> {
        Interface {
            dev,
            kind: InterfaceType::Physical,
            buff: RefCell::new([0u8; 2048]),
        }
    }
}
