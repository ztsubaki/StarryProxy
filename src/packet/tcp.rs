pub(super) fn check_tcp(data: &[u8], source: u32, destination: u32) -> bool {
    if data.len() < 20 {
        return false;
    }
    if (data[12] >> 4) * 4 > data.len() as u8 || (data[12] >> 4) * 4 < 20 {
        return false;
    }
    let checksum = ((data[16] as u16) << 8) + data[17] as u16;
    if let Some(n) = tcp_checksum(data, source, destination) {
        if n != checksum {
            return false;
        }
    } else {
        return false;
    }
    true
}
fn tcp_checksum(data: &[u8], source: u32, destination: u32) -> Option<u16> {
    if data.len() % 2 != 0 || data.len() < 20 {
        return None;
    }
    let mut sum: u32 = 0;
    sum += ((source >> 16) as u16) as u32;
    sum += ((source & 0xFFFF) as u16) as u32;
    sum += ((destination >> 16) as u16) as u32;
    sum += ((destination & 0xFFFF) as u16) as u32;
    sum += 6;
    sum += data.len() as u32;
    for i in (0..data.len()).step_by(2) {
        if i == 16 {
            continue;
        }
        let word = ((data[i] as u16) << 8) + data[i + 1] as u16;
        sum += word as u32;
    }
    return Some(((sum >> 16) + (sum & 0xFFFF)) as u16);
}
