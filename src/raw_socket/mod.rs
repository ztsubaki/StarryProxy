use crate::config::BUFFER_SIZE;
use crate::interface::InterfaceDevice;
use crate::packet::{self, Packet};
use libc::{AF_INET, IPPROTO_ICMP, IPPROTO_UDP, SOCK_RAW, c_int, c_void, sockaddr_in, socklen_t};
use log::{debug, info, trace};
use std::cell::RefCell;
use std::io::{self, Error, ErrorKind};
use std::mem;
use std::os::unix::io::{AsRawFd, RawFd};
use tokio::io::unix::AsyncFd;
use tokio::select;

pub struct RawSocketDevice {
    udp_fd: RawSocketFd,
    icmp_fd: RawSocketFd,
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
        RawSocketFd::set_fwmark(fd)?;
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

    async fn send_raw(&self, buffer: &[u8], dest_addr: u32, dest_port: u16) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.writable().await?;

            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();

                let mut addr: sockaddr_in = unsafe { mem::zeroed() };
                addr.sin_family = libc::AF_INET as u16;
                addr.sin_addr.s_addr = dest_addr;
                addr.sin_port = dest_port.to_be();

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
        let icmp_fd = RawSocketFd::new(libc::IPPROTO_ICMP)?;
        let udp_fd = RawSocketFd::new(libc::IPPROTO_UDP)?;

        Ok(RawSocketDevice {
            icmp_fd,
            udp_fd,
            udp_buffer: RefCell::new([0u8; BUFFER_SIZE]),
            icmp_buffer: RefCell::new([0u8; BUFFER_SIZE]),
        })
    }
}

impl InterfaceDevice for RawSocketDevice {
    async fn recv(&self) -> io::Result<Packet> {
        let mut udp_buffer = self.udp_buffer.borrow_mut();
        let mut icmp_buffer = self.icmp_buffer.borrow_mut();
        let (nbytes, proto) = select! {
            result = self.udp_fd.recv_raw(&mut udp_buffer[..]) => (result?,IPPROTO_UDP),
            result = self.icmp_fd.recv_raw(&mut icmp_buffer[..]) => (result?,IPPROTO_ICMP),
        };
        if nbytes == 0 {
            return Err(Error::new(ErrorKind::UnexpectedEof, "Received 0 bytes"));
        }

        let packet = match proto {
            IPPROTO_ICMP => Packet::new(&icmp_buffer[..nbytes]),
            IPPROTO_UDP => Packet::new(&udp_buffer[..nbytes]),
            _ => unreachable!(),
        };
        Ok(packet)
    }

    async fn send(&self, mut packet: Packet) -> io::Result<usize> {
        packet.prepare_packet();
        let destination = packet.get_nat_destination().unwrap().0;
        let dest_ip = destination.0 as u32
            | ((destination.1 as u32) << 8)
            | ((destination.2 as u32) << 16)
            | ((destination.3 as u32) << 24);
        match packet.l4_protocol {
            crate::packet::L4Protocol::UDP => {
                let nbytes = self
                    .udp_fd
                    .send_raw(
                        packet.get_payload(),
                        dest_ip,
                        packet.get_nat_destination().unwrap().1,
                    )
                    .await?;
                Ok(nbytes)
            }
            crate::packet::L4Protocol::ICMP => {
                let nbytes = self
                    .icmp_fd
                    .send_raw(packet.get_payload(), dest_ip, 0)
                    .await?;
                Ok(nbytes)
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "RawSocketDevice only supports ICMP and UDP",
                ));
            }
        }
    }
}

impl Drop for RawSocketDevice {
    fn drop(&mut self) {
        info!("Dropping RawSocketDevice");
    }
}
