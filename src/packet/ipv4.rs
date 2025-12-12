pub(super) fn check_ipv4(data: &[u8]) -> bool {
    if data.len() < 20 {
        return false;
    }
    let version = data[0] >> 4;
    if version != 4 {
        return false;
    }
    let ihl = data[0] & 0x0F;
    if ihl < 5 || (ihl * 4) as usize > data.len() {
        return false;
    }
    let total_length = ((data[2] as u16) << 8) + data[3] as u16;
    if total_length as usize != data.len() {
        return false;
    }
    let checksum = data[10] as u16 * 256 + data[11] as u16;
    if let Some(n) = ipv4_checksum(&data[0..(ihl * 4) as usize]) {
        if n != checksum {
            return false;
        }
    } else {
        return false;
    }
    true
}
fn ipv4_checksum(data: &[u8]) -> Option<u16> {
    if data.len() % 2 != 0 || data.len() < 20 {
        return None;
    }
    let mut sum: u32 = 0;
    for i in (0..data.len()).step_by(2) {
        if i == 10 {
            continue;
        }
        let word = ((data[i] as u16) << 8) + data[i + 1] as u16;
        sum += word as u32;
    }
    return Some(((sum >> 16) + (sum & 0xFFFF)) as u16);
}
