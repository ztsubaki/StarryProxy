use crate::config::BUFFER_SIZE;
use crate::interface::InterfaceDevice;
use crate::packet::IpPacket;
use libc::{
    AF_INET, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, SOCK_RAW, c_int, c_void, sockaddr_in,
    socklen_t,
};
use log::{debug, info, warn};
use pnet::packet::Packet;
use pnet::util::Octets;
use std::cell::RefCell;
use std::io::{self, Error, ErrorKind};
use std::mem;
use std::os::unix::io::{AsRawFd, RawFd};
use tokio::io::unix::AsyncFd;
use tokio::select;

pub struct RawSocketDevice {
    read_tcp_fd: RawSocketFd,
    read_udp_fd: RawSocketFd,
    read_icmp_fd: RawSocketFd,
    write_fd: RawSocketFd,
    tcp_buffer: RefCell<[u8; BUFFER_SIZE]>,
    udp_buffer: RefCell<[u8; BUFFER_SIZE]>,
    icmp_buffer: RefCell<[u8; BUFFER_SIZE]>,
}

struct RawSocketFd {
    fd: AsyncFd<RawFd>,
}

impl RawSocketFd {
    fn new(protocol: c_int) -> io::Result<Self> {
        let fd = unsafe { libc::socket(AF_INET, SOCK_RAW, protocol) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        RawSocketFd::set_nonblocking(fd)?;
        if protocol == libc::IPPROTO_ICMP {
            //RawSocketFd::set_ip_hdrincl(fd)?;
            RawSocketFd::set_fwmark(fd)?;
        }
        Ok(RawSocketFd {
            fd: AsyncFd::new(fd)?,
        })
    }

    fn set_nonblocking(fd: c_int) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
        if flags < 0 {
            return Err(Error::last_os_error());
        }

        let ret = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if ret < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    fn set_fwmark(fd: c_int) -> io::Result<()> {
        let enable: c_int = 0x7F;
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &enable as *const _ as *const c_void,
                mem::size_of::<c_int>() as socklen_t,
            )
        };
        if ret < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unused)]
    fn set_ip_hdrincl(fd: c_int) -> io::Result<()> {
        let enable: c_int = 1;
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_HDRINCL,
                &enable as *const _ as *const c_void,
                mem::size_of::<c_int>() as socklen_t,
            )
        };
        if ret < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    async fn recv_raw(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;

            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                let ret = unsafe {
                    libc::recvfrom(
                        fd,
                        buffer.as_mut_ptr() as *mut c_void,
                        buffer.len(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };

                if ret < 0 {
                    let err = Error::last_os_error();
                    return Err(err);
                }

                Ok(ret as usize)
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    async fn send_raw(&self, buffer: &[u8], dest_addr: u32) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.writable().await?;

            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();

                let mut addr: sockaddr_in = unsafe { mem::zeroed() };
                addr.sin_family = libc::AF_INET as u16;
                addr.sin_addr.s_addr = dest_addr;

                let ret = unsafe {
                    libc::sendto(
                        fd,
                        buffer.as_ptr() as *const c_void,
                        buffer.len(),
                        0,
                        &addr as *const sockaddr_in as *const libc::sockaddr,
                        mem::size_of::<sockaddr_in>() as socklen_t,
                    )
                };

                if ret < 0 {
                    let err = Error::last_os_error();
                    if err.kind() == ErrorKind::WouldBlock {
                        return Err(err);
                    }
                    return Err(err);
                }

                Ok(ret as usize)
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

impl Drop for RawSocketFd {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd.as_raw_fd());
        }
        debug!("Raw socket fd {} closed", self.fd.as_raw_fd());
    }
}

impl RawSocketDevice {
    pub fn new() -> io::Result<Self> {
        let read_tcp_fd = RawSocketFd::new(libc::IPPROTO_TCP)?;
        let write_fd = RawSocketFd::new(libc::IPPROTO_ICMP)?;
        let read_udp_fd = RawSocketFd::new(libc::IPPROTO_UDP)?;
        let read_icmp_fd = RawSocketFd::new(libc::IPPROTO_ICMP)?;

        Ok(RawSocketDevice {
            read_tcp_fd,
            read_udp_fd,
            read_icmp_fd,
            write_fd,
            tcp_buffer: RefCell::new([0u8; BUFFER_SIZE]),
            udp_buffer: RefCell::new([0u8; BUFFER_SIZE]),
            icmp_buffer: RefCell::new([0u8; BUFFER_SIZE]),
        })
    }
}

impl InterfaceDevice for RawSocketDevice {
    async fn recv(&self) -> io::Result<IpPacket> {
        let mut tcp_buffer = self.tcp_buffer.borrow_mut();
        let mut udp_buffer = self.udp_buffer.borrow_mut();
        let mut icmp_buffer = self.icmp_buffer.borrow_mut();
        let (nbytes, proto) = select! {
            result = self.read_tcp_fd.recv_raw(&mut tcp_buffer[..]) => (result?,IPPROTO_TCP),
            result = self.read_udp_fd.recv_raw(&mut udp_buffer[..]) => (result?,IPPROTO_UDP),
            result = self.read_icmp_fd.recv_raw(&mut icmp_buffer[..]) => (result?,IPPROTO_ICMP),

        };
        if nbytes == 0 {
            return Err(Error::new(ErrorKind::UnexpectedEof, "Received 0 bytes"));
        }

        let packet = match proto {
            IPPROTO_TCP => IpPacket::from_ip(&tcp_buffer[..nbytes]),
            IPPROTO_UDP => IpPacket::from_ip(&udp_buffer[..nbytes]),
            IPPROTO_ICMP => IpPacket::from_ip(&icmp_buffer[..nbytes]),
            _ => unreachable!(),
        };
        Ok(packet)
    }

    async fn send(&self, packet: &IpPacket) -> io::Result<usize> {
        let (bytes, dest_addr) = match packet {
            IpPacket::Ipv4(ipv4_pack) => {
                let dest = ipv4_pack.get_destination();
                let dest_addr = u32::from_le_bytes(dest.octets());
                (ipv4_pack.payload(), dest_addr)
            }
            IpPacket::Ipv6(_ipv6_pack) => {
                warn!("IPv6 not supported in raw socket yet");
                return Err(Error::new(ErrorKind::Unsupported, "IPv6 not supported"));
            }
            IpPacket::Other(_raw_data) => {
                warn!("Cannot send raw packet without proper IP header");
                return Err(Error::new(ErrorKind::InvalidInput, "Invalid packet type"));
            }
        };

        let nbytes = self.write_fd.send_raw(bytes, dest_addr).await?;
        Ok(nbytes)
    }
}

impl Drop for RawSocketDevice {
    fn drop(&mut self) {
        info!("Dropping RawSocketDevice");
    }
}
