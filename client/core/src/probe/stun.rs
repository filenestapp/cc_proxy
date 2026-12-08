//! STUN Binding response parsing shared by the network checks.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

pub const STUN_COOKIE: [u8; 4] = 0x2112_A442_u32.to_be_bytes();

fn word(packet: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        packet.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

pub fn binding_ipv4(host: &str, port: u16, timeout: Duration) -> io::Result<Ipv4Addr> {
    let peer = (host, port)
        .to_socket_addrs()?
        .find(|address| address.is_ipv4())
        .ok_or(io::ErrorKind::AddrNotAvailable)?;
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(peer)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    let mut request = [0; 20];
    request[1] = 1;
    request[4..8].copy_from_slice(&STUN_COOKIE);
    getrandom::fill(&mut request[8..])
        .map_err(|_| io::Error::other("STUN transaction ID is unavailable"))?;
    socket.send(&request)?;
    let mut reply = [0; 2048];
    let size = socket.recv(&mut reply)?;
    match stun_address(&reply[..size], &request[8..]) {
        Some(IpAddr::V4(address)) => Ok(address),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

pub fn stun_address(packet: &[u8], transaction: &[u8]) -> Option<IpAddr> {
    if packet.get(..2)? != [1, 1]
        || packet.get(4..8)? != STUN_COOKIE
        || packet.get(8..20)? != transaction
    {
        return None;
    }
    let end = 20 + usize::from(word(packet, 2)?);
    let packet = packet.get(..end)?;
    let mut cursor = 20;
    let mut mapped = None;
    while cursor < end {
        let kind = word(packet, cursor)?;
        let length = usize::from(word(packet, cursor + 2)?);
        let body = packet.get(cursor + 4..cursor + 4 + length)?;
        cursor += 4 + length.next_multiple_of(4);
        if cursor > end {
            return None;
        }
        let xor = matches!(kind, 0x0020 | 0x8020);
        if !xor && kind != 0x0001 {
            continue;
        }
        let size = match body.get(1)? {
            1 => 4,
            2 => 16,
            _ => continue,
        };
        let mut address = [0; 16];
        address[..size].copy_from_slice(body.get(4..size + 4)?);
        if xor {
            for (byte, mask) in address[..size]
                .iter_mut()
                .zip(STUN_COOKIE.iter().chain(transaction))
            {
                *byte ^= mask;
            }
        }
        let ip = if size == 4 {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&address[..4]).ok()?))
        } else {
            IpAddr::V6(Ipv6Addr::from(address))
        };
        if xor {
            return Some(ip);
        }
        mapped = Some(ip);
    }
    mapped
}
