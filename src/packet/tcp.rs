/*
   Transmission Control Protocol Header Format
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |          Source Port          |       Destination Port        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Sequence Number                        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                    Acknowledgment Number                      |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |  Data |       |C|E|U|A|P|R|S|F|                               |
   | Offset| Rsrvd |W|C|R|C|S|S|Y|I|            Window             |
   |       |       |R|E|G|K|H|T|N|N|                               |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |           Checksum            |         Urgent Pointer        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                           [Options]                           |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                                                               :
   :                             Data                              :
   :                                                               |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/

pub const ACK: u8 = 0x10;
pub const SYN: u8 = 0x02;
pub const FIN: u8 = 0x01;
pub const RST: u8 = 0x04;

#[allow(unused)]
pub(super) fn get_sequence_number(data: &[u8]) -> u32 {
    assert!(data.len() >= 8);
    ((data[4] as u32) << 24) + ((data[5] as u32) << 16) + ((data[6] as u32) << 8) + (data[7] as u32)
}

#[allow(unused)]
pub(super) fn get_acknowledgment_number(data: &[u8]) -> u32 {
    assert!(data.len() >= 12);
    ((data[8] as u32) << 24)
        + ((data[9] as u32) << 16)
        + ((data[10] as u32) << 8)
        + (data[11] as u32)
}

#[allow(unused)]
pub(super) fn get_data_offset(data: &[u8]) -> u8 {
    assert!(data.len() >= 13);
    data[12] >> 4
}

pub(super) fn get_flags(data: &[u8]) -> u8 {
    assert!(data.len() >= 14);
    data[13] & 0x3F
}

pub(super) fn check_tcp(
    data: &[u8],
    source: (u8, u8, u8, u8),
    destination: (u8, u8, u8, u8),
) -> bool {
    if data.len() < 20 {
        return false;
    }
    if (data[12] >> 4) * 4 > data.len() as u8 || (data[12] >> 4) * 4 < 20 {
        return false;
    }
    let checksum = ((data[16] as u16) << 8) + data[17] as u16;
    let n = tcp_checksum(data, source, destination);
    if n != checksum {
        return false;
    }
    true
}
fn tcp_checksum(data: &[u8], source: (u8, u8, u8, u8), destination: (u8, u8, u8, u8)) -> u16 {
    assert!(data.len() >= 20);
    let mut sum: u32 = 0;
    sum += (((source.0 as u16) << 8) | source.1 as u16) as u32;
    sum += (((source.2 as u16) << 8) | source.3 as u16) as u32;
    sum += (((destination.0 as u16) << 8) | destination.1 as u16) as u32;
    sum += (((destination.2 as u16) << 8) | destination.3 as u16) as u32;
    sum += 6;
    sum += data.len() as u32;
    for i in (0..data.len() - 1).step_by(2) {
        if i == 16 {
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
    assert!(data.len() >= 20);
    data[0] = (new_port >> 8) as u8;
    data[1] = (new_port & 0xFF) as u8;
}

pub(super) fn change_destination_port(data: &mut [u8], new_port: u16) {
    assert!(data.len() >= 20);
    data[2] = (new_port >> 8) as u8;
    data[3] = (new_port & 0xFF) as u8;
}

pub(super) fn prepare_packet(
    data: &mut [u8],
    source: (u8, u8, u8, u8),
    destination: (u8, u8, u8, u8),
) {
    assert!(data.len() >= 20);
    let checksum = tcp_checksum(data, source, destination);
    data[16] = (checksum >> 8) as u8;
    data[17] = (checksum & 0xFF) as u8;
}
