pub fn is_tun_address(addr: (u8, u8, u8, u8)) -> bool {
    use crate::config::TUN_IP;
    addr.0 == TUN_IP.0
        && addr.1 == TUN_IP.1
        && addr.2 == TUN_IP.2
        && (addr.3 as u8 & 252) == (TUN_IP.3 & 252) //252 is 0xFC
}
