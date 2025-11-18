use log::{warn};
use crate::l4::L4DataPack;

pub struct Ipv4Datapack {
    pub ihl: u8,
    pub tos: u8,
    pub total_length: u16,
    pub identification: u16,
    pub df: bool,
    pub mf: bool,
    pub offset: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub src_addr: [u8; 4],
    pub dst_addr: [u8; 4],
    pub options: Vec<u8>,
    pub payload: L4DataPack,
}

pub enum L3Datapack {
    Ipv4(Ipv4Datapack),
    Ipv6(Ipv4Datapack),
    Raw(Vec<u8>),
}

impl L3Datapack{
    pub fn from_bytes(data: &[u8]) -> Self {
        if data.len() < 1 {
            return L3Datapack::Raw(data.to_vec());
        }
        match data[0] >> 4 {
            4 => {
                if let Some(ipv4_pack) = Ipv4Datapack::form_bytes(data) {
                    L3Datapack::Ipv4(ipv4_pack)
                } else {
                    L3Datapack::Raw(data.to_vec())
                }
            }
            6 => {
                // IPv6 not implemented yet
                L3Datapack::Raw(data.to_vec())
            }
            _ => L3Datapack::Raw(data.to_vec()),
        }
    }
}

impl Ipv4Datapack {
    fn form_bytes(data: &[u8]) -> Option<Ipv4Datapack> {
        if data.len() < 20 {
            return None;
        }
        if (data[0] >> 4) != 4{
            return None;
        }
        let ihl = (data[0] & 0x0f) * 4;
        if ihl < 20 || ihl > 60 || data.len() < ihl as usize {
            return None;
        }
        if data.len() < (ihl as usize) {
            return None;
        }
        let tos = data[1];
        let total_length = ((data[2] as u16) << 8) | (data[3] as u16);
        if total_length as usize != data.len() {
            return None;
        }
        let identification = ((data[4] as u16) << 8) | (data[5] as u16);
        if (data[6] & 0x80) != 0 {
            return None;
        }
        let df = (data[6] & 0x40) != 0;
        let mf = (data[6] & 0x20) != 0;
        let offset = (((data[6] & 0x1f) as u16) << 8) | (data[7] as u16);
        if offset != 0 {
            warn!("fragmented ipv4 packet not supported");
        }
        let ttl = data[8];
        let protocol = data[9];
        let header_checksum = ((data[10] as u16) << 8) | (data[11] as u16);
        let checksum = Ipv4Datapack::check_sum(&data[0..ihl as usize]);
        if checksum != header_checksum {
            return None;
        }
        let src_addr = [data[12], data[13], data[14], data[15]];
        let dst_addr = [data[16], data[17], data[18], data[19]];
        let options = if ihl > 20 {
                data[20..ihl as usize].to_vec()
            } else {
                Vec::new()
        };
        let payload = data[ihl as usize..].to_vec();
        Some(Ipv4Datapack {
            ihl,
            tos,
            total_length,
            identification,
            df,
            mf,
            offset,
            ttl,
            protocol,
            src_addr,
            dst_addr,
            options,
            payload: L4DataPack::from_bytes(&payload, protocol).unwrap(),
        })
    }
    fn check_sum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i < data.len() {
            if i == 10 || i == 11 {
                i += 1;
                continue;
            }
            let word = if i + 1 < data.len() {
                ((data[i] as u16) << 8) | (data[i + 1] as u16)
            } else {
                (data[i] as u16) << 8
            };
            sum += word as u32;
            i += 2;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
    pub fn to_bytes(&self,buff : &mut [u8]) -> Option<usize> {
        if buff.len() < self.total_length as usize {
            return None;
        }
        let ihl_bytes = self.ihl as usize;
        buff[0] = (4 << 4) | (self.ihl & 0x0f);
        buff[1] = self.tos;
        buff[2] = (self.total_length >> 8) as u8;
        buff[3] = (self.total_length & 0xff) as u8;
        buff[4] = (self.identification >> 8) as u8;
        buff[5] = (self.identification & 0xff) as u8;
        let mut flags_offset: u16 = 0;
        if self.df {
            flags_offset |= 0x4000;
        }
        if self.mf {
            flags_offset |= 0x2000;
        }
        flags_offset |= self.offset & 0x1fff;
        buff[6] = (flags_offset >> 8) as u8;
        buff[7] = (flags_offset & 0xff) as u8;
        buff[8] = self.ttl;
        buff[9] = self.protocol;
        buff[10] = 0;
        buff[11] = 0;
        buff[12..16].copy_from_slice(&self.src_addr);
        buff[16..20].copy_from_slice(&self.dst_addr);
        if ihl_bytes > 20 {
            buff[20..ihl_bytes].copy_from_slice(&self.options);
        }
        let checksum = Ipv4Datapack::check_sum(&buff[0..ihl_bytes]);
        buff[10] = (checksum >> 8) as u8;
        buff[11] = (checksum & 0xff) as u8;
        buff[ihl_bytes..self.total_length as usize].copy_from_slice(&self.payload.to_bytes());
        Some(self.total_length as usize)
    }
}

