pub(super) fn check_udp(data: &[u8], source: u32, destination: u32) -> bool {
    if data.len() < 8 {
        return false;
    }
    let length = ((data[4] as u16) << 8) + data[5] as u16;
    if length as usize != data.len() {
        return false;
    }
    let checksum = ((data[6] as u16) << 8) + data[7] as u16;
    if let Some(n) = udp_checksum(data, source, destination) {
        if n != checksum {
            return false;
        }
    } else {
        return false;
    }
    true
}
fn udp_checksum(data: &[u8], source: u32, destination: u32) -> Option<u16> {
    if data.len() % 2 != 0 || data.len() < 8 {
        return None;
    }
    let mut sum: u32 = 0;
    sum += ((source >> 16) as u16) as u32;
    sum += ((source & 0xFFFF) as u16) as u32;
    sum += ((destination >> 16) as u16) as u32;
    sum += ((destination & 0xFFFF) as u16) as u32;
    sum += 17;
    sum += data.len() as u32;
    for i in (0..data.len()).step_by(2) {
        if i == 6 {
            continue;
        }
        let word = ((data[i] as u16) << 8) + data[i + 1] as u16;
        sum += word as u32;
    }
    return Some(((sum >> 16) + (sum & 0xFFFF)) as u16);
}
