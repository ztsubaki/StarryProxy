use libc::{AF_INET, FIONBIO, IPPROTO_ICMP, IPPROTO_RAW, SOCK_RAW, ioctl, socket};
use log::{info};
use std::io::Error;
use std::os::fd::AsRawFd;
use tokio::io::unix::AsyncFd;

use crate::interface::InterfaceDevice;

pub struct RawSocket {
    async_fd: AsyncFd<i32>,
    write_fd: AsyncFd<i32>,
}

impl RawSocket {
    pub fn new(_address: &str) -> Self {
        let fd;
        let write_fd;
        unsafe {
            fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
            write_fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
        }
        if fd == -1 || write_fd == -1 {
            panic!("{}", Error::last_os_error());
        }
        unsafe {
            if ioctl(fd, FIONBIO, &mut 1) == -1 {
                panic!("{}", Error::last_os_error());
            }
            if ioctl(write_fd, FIONBIO, &mut 1) == -1 {
                panic!("{}", Error::last_os_error());
            }
        }
        let async_fd = AsyncFd::new(fd).unwrap();
        let write_fd = AsyncFd::new(write_fd).unwrap();
        RawSocket { async_fd , write_fd}
    }
}

impl InterfaceDevice for RawSocket {
    async fn recv(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let mut guard = self.async_fd.readable().await?;
            match guard.try_io(|inner| {
                let ret =
                    unsafe { libc::recv(inner.as_raw_fd(), buffer.as_mut_ptr() as *mut _, buffer.len(), 0) };
                if ret < 0 {
                    Err(Error::last_os_error())
                } else {
                    Ok(ret as usize)
                }
            }) {
                Ok(Err(e)) => {
                    return Err(e)
                }
                Ok(Ok(size)) => {
                    return Ok(size);
                }
                Err(_would_block) => {
                    continue;
                }
            }
        }
    }
    async fn send(&self, buffer: &[u8]) -> std::io::Result<usize> {
        loop{
            let mut guard = self.write_fd.writable().await?;
            match guard.try_io(|inner| {
                let ret =
                    unsafe { libc::send(inner.as_raw_fd(), buffer.as_ptr() as *const _, buffer.len(), 0) };
                if ret < 0 {
                    Err(Error::last_os_error())
                } else {
                    Ok(ret as usize)
                }
            }) {
                Ok(Err(e)) => {
                    return Err(e)
                }
                Ok(Ok(size)) => {
                    return Ok(size);
                }
                Err(_would_block) => {
                    continue;
                }
            }
        }
    }
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        let fd = self.async_fd.as_raw_fd();
        unsafe {
            libc::close(fd);
        }
        info!("Raw socket closed");
    }
}
