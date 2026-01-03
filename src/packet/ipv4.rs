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
    if checksum != ipv4_checksum(&data[0..(ihl * 4) as usize]) {
        return false;
    }
    true
}
fn ipv4_checksum(data: &[u8]) -> u16 {
    assert!(data.len() % 2 == 0 && data.len() >= 20);
    let mut sum: u32 = 0;
    for i in (0..data.len()).step_by(2) {
        if i == 10 {
            continue;
        }
        let word = ((data[i] as u16) << 8) + data[i + 1] as u16;
        sum += word as u32;
    }
    return !(((sum >> 16) + (sum & 0xFFFF)) as u16);
}
pub(super) fn get_ttl(data: &[u8]) -> u8 {
    assert!(data.len() >= 9);
    data[8]
}

pub(super) fn prepare_packet(data: &mut [u8]) {
    assert!(data.len() >= 20);
    data[8] = data[8].saturating_sub(1);
    let checksum = ipv4_checksum(get_header(data));
    data[10] = (checksum >> 8) as u8;
    data[11] = (checksum & 0xFF) as u8;
}

pub(super) fn change_source_ip(data: &mut [u8], new_ip: (u8, u8, u8, u8)) {
    assert!(data.len() >= 20);
    data[12] = new_ip.0;
    data[13] = new_ip.1;
    data[14] = new_ip.2;
    data[15] = new_ip.3;
    let checksum = ipv4_checksum(get_header(data));
    data[10] = (checksum >> 8) as u8;
    data[11] = (checksum & 0xFF) as u8;
}

pub(super) fn change_destination_ip(data: &mut [u8], new_ip: (u8, u8, u8, u8)) {
    assert!(data.len() >= 20);
    data[16] = new_ip.0;
    data[17] = new_ip.1;
    data[18] = new_ip.2;
    data[19] = new_ip.3;
    let checksum = ipv4_checksum(get_header(data));
    data[10] = (checksum >> 8) as u8;
    data[11] = (checksum & 0xFF) as u8;
}

pub(super) fn get_header(data: &[u8]) -> &[u8] {
    assert!(data.len() >= 20);
    let ihl = data[0] & 0x0F;
    assert!((ihl * 4) as usize <= data.len());
    &data[0..(ihl * 4) as usize]
}

pub(super) fn get_header_length(data: &[u8]) -> usize {
    assert!(data.len() >= 20);
    let ihl = data[0] & 0x0F;
    (ihl * 4) as usize
}

pub(super) fn set_ttl(data: &mut [u8], ttl: u8) {
    assert!(data.len() >= 12);
    data[8] = ttl;
    let checksum = ipv4_checksum(get_header(data));
    data[10] = (checksum >> 8) as u8;
    data[11] = (checksum & 0xFF) as u8;
}
