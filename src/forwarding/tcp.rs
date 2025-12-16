use crate::config;
use crate::nat::TCP_NAT_TABLE;
use crate::rule::{Action, handle_tcp_connection};
use log::{debug, info, warn};
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::os::fd::FromRawFd;
use std::os::unix::io::AsRawFd;
use std::os::unix::io::IntoRawFd;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpSocket;
use tokio::net::TcpStream;

use crate::config::CONFIG;

pub(super) async fn listen() {
    let addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            config::TUN_IP.0,
            config::TUN_IP.1,
            config::TUN_IP.2,
            (config::TUN_IP.3 & 0xFC) + 2,
        )),
        CONFIG.listeners[0].port,
    );
    let listener = TcpListener::bind(addr).await.unwrap();
    info!("TCP forwarder listening started");
    loop {
        let (inbound, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            let port = inbound.peer_addr().unwrap().port();
            let tcp_nat_table = TCP_NAT_TABLE.read().await;
            if let Some(entry) = tcp_nat_table.get_entry(port).clone() {
                let entry = entry.clone();
                drop(tcp_nat_table);
                if let Action::Drop = handle_tcp_connection(&entry) {
                    return;
                }
                let remote = match try_connect(&entry).await {
                    Ok(stream) => stream,
                    Err(e) => {
                        warn!(
                            "Failed to connect to remote {:?}:{}, dropping connection: {}",
                            entry.dst_ip, entry.dst_port, e
                        );
                        return;
                    }
                };
                tokio::spawn(async move {
                    forward(inbound, remote).await;
                });
            } else {
                drop(tcp_nat_table);
                warn!("No TCP NAT entry found for incoming connection, dropping");
                return;
            }
        });
    }
}

async fn try_connect(entry: &crate::nat::NatEntry) -> std::io::Result<TcpStream> {
    let addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            entry.dst_ip.0,
            entry.dst_ip.1,
            entry.dst_ip.2,
            entry.dst_ip.3,
        )),
        entry.dst_port,
    );
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    let fd = socket.as_raw_fd();
    let fwmark: u32 = 0x7F;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &fwmark as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(std::io::Error::last_os_error());
    }
    socket.set_nonblocking(true)?;
    let tokio_socket = unsafe { TcpSocket::from_raw_fd(socket.into_raw_fd()) };
    tokio_socket.connect(addr).await
}

async fn forward(mut local: TcpStream, mut remote: TcpStream) {
    let (mut ri, mut wi) = local.split();
    let (mut ro, mut wo) = remote.split();

    let client_to_server = async {
        loop {
            let mut buff = vec![0u8; 4096];
            let n = ri.read(&mut buff[..]).await?;
            if n == 0 {
                break;
            }
            wo.write_all(&buff[..n]).await?;
        }
        wo.flush().await?;
        wo.shutdown().await
    };

    let server_to_client = async {
        loop {
            let mut buff = vec![0u8; 4096];
            let n = ro.read(&mut buff[..]).await?;
            if n == 0 {
                break;
            }
            wi.write_all(&buff[..n]).await?;
        }
        wi.flush().await?;
        wi.shutdown().await
    };

    tokio::try_join!(client_to_server, server_to_client).unwrap();
}
