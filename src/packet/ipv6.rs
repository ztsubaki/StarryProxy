pub(super) fn check_ipv6(data: &[u8]) -> bool {
    if data.len() < 40 {
        return false;
    }
    let version = data[0] >> 4;
    if version != 6 {
        return false;
    }
    true
}
