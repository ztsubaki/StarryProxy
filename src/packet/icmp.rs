pub(super) fn check_icmp(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let checksum = ((data[2] as u16) << 8) + data[3] as u16;
    if let Some(n) = icmp_checksum(data) {
        if n != checksum {
            return false;
        }
    } else {
        return false;
    }
    true
}

fn icmp_checksum(data: &[u8]) -> Option<u16> {
    if data.len() % 2 != 0 || data.len() < 8 {
        return None;
    }
    let mut sum: u32 = 0;
    for i in (0..data.len()).step_by(2) {
        if i == 2 {
            continue;
        }
        let word = ((data[i] as u16) << 8) + data[i + 1] as u16;
        sum += word as u32;
    }
    return Some(((sum >> 16) + (sum & 0xFFFF)) as u16);
}
