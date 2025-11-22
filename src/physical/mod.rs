use pnet::datalink;
use pnet::datalink::{Channel, NetworkInterface};
use pnet::packet::Packet;
use pnet::packet::ipv4::Ipv4Packet;
use std::sync::{Arc, Mutex};
use log::{info, error, debug, warn};
use std::io;

use crate::interface::InterfaceDevice;
use crate::packet::IpPacket;

pub struct PhysicalDevice {
    interface_name: String,
    tx: Arc<Mutex<Box<dyn datalink::DataLinkSender>>>,
    rx: Arc<Mutex<Box<dyn datalink::DataLinkReceiver>>>,
}

impl PhysicalDevice {
    pub fn new(interface_name: &str) -> Result<Self, String> {
        info!("初始化物理网络接口: {}", interface_name);

        let interfaces = datalink::interfaces();

        let interface = interfaces
            .into_iter()
            .find(|iface| iface.name == interface_name)
            .ok_or_else(|| warn!("找不到网络接口: {}", interface_name)).unwrap();

        info!("找到网络接口: {} (MAC: {:?})", interface.name, interface.mac);

        let channel = match datalink::channel(&interface, Default::default()) {
            Ok(Channel::Ethernet(tx, rx)) => {
                info!("成功创建以太网通道");
                (tx, rx)
            }
            Ok(_) => {
                return Err(format!(
                    "不支持的通道类型，需要以太网通道: {}",
                    interface_name
                ));
            }
            Err(e) => {
                return Err(format!(
                    "创建数据链路通道失败: {} - {}",
                    interface_name, e
                ));
            }
        };

        Ok(PhysicalDevice {
            interface_name: interface_name.to_string(),
            tx: Arc::new(Mutex::new(channel.0)),
            rx: Arc::new(Mutex::new(channel.1)),
        })
    }

    pub fn name(&self) -> &str {
        &self.interface_name
    }

    pub fn list_interfaces() -> Vec<NetworkInterface> {
        datalink::interfaces()
    }

    pub fn print_available_interfaces() {
        let interfaces = Self::list_interfaces();
        info!("可用的网络接口:");
        for iface in interfaces {
            info!(
                "  - {} (MAC: {:?}, UP: {}, IPs: {:?})",
                iface.name,
                iface.mac,
                iface.is_up(),
                iface.ips
            );
        }
    }
}

impl InterfaceDevice for PhysicalDevice {
    async fn recv(&self) -> io::Result<IpPacket> {
        let rx = self.rx.clone();

        tokio::task::spawn_blocking(move || {
            let mut rx_guard = rx.lock().unwrap();
            match rx_guard.next() {
                Ok(packet) => match IpPacket::from_ethernet(packet){
                    Some(ip_packet) => Ok(ip_packet),
                    None => Err(io::Error::new(io::ErrorKind::InvalidData, "Wrong ethernet frame")),   
                },
                Err(e) => Err(e),
            }
        }).await.unwrap_or_else(|e| Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
    }

    async fn send(&self, buffer: &IpPacket) -> io::Result<usize> {
        /*
        let tx = self.tx.clone();
        let data = buffer.to_vec();
        let len = data.len();

        tokio::task::spawn_blocking(move || {
            let mut tx_guard = tx.lock().unwrap();

            match tx_guard.send_to(&data, None) {
                Some(Ok(())) => {
                    debug!("通过物理接口发送 {} 字节", len);
                    Ok(len)
                }
                Some(Err(e)) => {
                    error!("发送数据包失败: {}", e);
                    Err(e)
                }
                None => {
                    error!("发送数据包失败: 通道已关闭");
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "通道已关闭"))
                }
            }
        })
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
        Err(io::Error::new(io::ErrorKind::Other, "Not implemented"))
    */
        Err(io::Error::new(io::ErrorKind::Other, "Not implemented"))
    }
}

impl Drop for PhysicalDevice {
    fn drop(&mut self) {
        info!("关闭物理网络接口: {}", self.interface_name);
    }
}
