use crate::config;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::net::TcpStream;

use crate::config::CONFIG;

pub async fn forward() {
    let addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            config::TUN_IP.0,
            config::TUN_IP.1,
            config::TUN_IP.2,
            config::TUN_IP.3,
        )),
        CONFIG.listeners[0].port,
    );
    let listener = TcpListener::bind(addr).await.unwrap();
    loop {
        let (mut inbound, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            let mut outbound = TcpStream::connect("example.com:80").await.unwrap();
            let (mut ri, mut wi) = inbound.split();
            let (mut ro, mut wo) = outbound.split();
            let client_to_server = tokio::io::copy(&mut ri, &mut wo);
            let server_to_client = tokio::io::copy(&mut ro, &mut wi);
            tokio::try_join!(client_to_server, server_to_client).unwrap();
        });
    }
}
