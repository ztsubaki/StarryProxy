struct TcpDataPack{
}

struct UdpDataPack{
}

struct IcmpDataPack{
}

pub enum L4DataPack {
    Tcp(TcpDataPack),
    Udp(UdpDataPack),
    Icmp(IcmpDataPack),
    Raw(Vec<u8>),
}

impl L4DataPack {
    pub fn from_bytes(data: &[u8], protocol: u8) -> Result<Self, &str> {
        match protocol {
        /*
            6 => {
                // Parse TCP packet
                Ok(L4DataPack::Tcp(TcpDataPack{}))
            }
            17 => {
                // Parse UDP packet
                Ok(L4DataPack::Udp(UdpDataPack{}))
            }
            1 => {
                // Parse ICMP packet
                Ok(L4DataPack::Icmp(IcmpDataPack{}))
            }
        */
            _ => Ok(L4DataPack::Raw(data.to_vec())),
        }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            L4DataPack::Tcp(_) => {
                // Serialize TCP packet
                vec![]
            }
            L4DataPack::Udp(_) => {
                // Serialize UDP packet
                vec![]
            }
            L4DataPack::Icmp(_) => {
                // Serialize ICMP packet
                vec![]
            }
            L4DataPack::Raw(data) => data.clone(),
        }
    }
}
