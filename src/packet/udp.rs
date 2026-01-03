pub(super) fn check_udp(
    data: &[u8],
    source: (u8, u8, u8, u8),
    destination: (u8, u8, u8, u8),
) -> bool {
    if data.len() < 8 {
        return false;
    }
    let length = ((data[4] as u16) << 8) + data[5] as u16;
    if length as usize != data.len() {
        return false;
    }
    let checksum = ((data[6] as u16) << 8) + data[7] as u16;
    let n = udp_checksum(data, source, destination);
    if n != checksum {
        return false;
    }
    true
}
fn udp_checksum(data: &[u8], source: (u8, u8, u8, u8), destination: (u8, u8, u8, u8)) -> u16 {
    assert!(data.len() >= 8);
    let mut sum: u32 = 0;
    sum += (((source.0 as u16) << 8) | source.1 as u16) as u32;
    sum += (((source.2 as u16) << 8) | source.3 as u16) as u32;
    sum += (((destination.0 as u16) << 8) | destination.1 as u16) as u32;
    sum += (((destination.2 as u16) << 8) | destination.3 as u16) as u32;
    sum += 17;
    sum += data.len() as u32;
    for i in (0..data.len() - 1).step_by(2) {
        if i == 6 {
            continue;
        }
        let word = ((data[i] as u16) << 8) + data[i + 1] as u16;
        sum += word as u32;
    }
    if data.len() % 2 != 0 {
        sum += ((data[data.len() - 1] as u16) << 8) as u32;
    }
    return !(((sum >> 16) + (sum & 0xFFFF)) as u16);
}

pub(super) fn change_source_port(data: &mut [u8], new_port: u16) {
    assert!(data.len() >= 8);
    data[0] = (new_port >> 8) as u8;
    data[1] = (new_port & 0xFF) as u8;
}

pub(super) fn change_destination_port(data: &mut [u8], new_port: u16) {
    assert!(data.len() >= 8);
    data[2] = (new_port >> 8) as u8;
    data[3] = (new_port & 0xFF) as u8;
}

pub(super) fn prepare_packet(
    data: &mut [u8],
    source: (u8, u8, u8, u8),
    destination: (u8, u8, u8, u8),
) {
    assert!(data.len() >= 8);
    let checksum = udp_checksum(data, source, destination);
    data[6] = (checksum >> 8) as u8;
    data[7] = (checksum & 0xFF) as u8;
}
