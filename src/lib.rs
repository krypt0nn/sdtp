// SPDX-License-Identifier: GPL-3.0-or-later
//
// sdtp - Stateless Data Transport Protocol
// Copyright (C) 2026  Nikita Podvirnyi <krypt0nn@vk.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, RwLock, Mutex};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Packet<'packet> {
    Ping,
    Pong,

    /// Connect to socket.
    Connect {
        payload: Cow<'packet, [u8]>
    },

    /// Accept socket connection.
    Handshake {
        payload: Cow<'packet, [u8]>
    },

    /// Stream segment.
    Segment {
        segment_id: u64,
        data: Cow<'packet, [u8]>
    },

    /// Accept stream segment.
    Accept {
        segment_id: u64
    },

    /// Close stream.
    Close
}

impl<'packet> Packet<'packet> {
    pub const PACKET_PING: u8      = 0;
    pub const PACKET_PONG: u8      = 1;
    pub const PACKET_CONNECT: u8   = 2;
    pub const PACKET_HANDSHAKE: u8 = 3;
    pub const PACKET_SEGMENT: u8   = 4;
    pub const PACKET_ACCEPT: u8    = 5;
    pub const PACKET_CLOSE: u8     = 6;

    pub const PING: [u8; 1]  = [Self::PACKET_PING];
    pub const PONG: [u8; 1]  = [Self::PACKET_PONG];
    pub const CLOSE: [u8; 1] = [Self::PACKET_CLOSE];

    pub fn to_bytes(&self) -> Box<[u8]> {
        match self {
            Self::Ping => Box::new(Self::PING),
            Self::Pong => Box::new(Self::PONG),

            Self::Connect { payload } => {
                let mut packet = Vec::with_capacity(1 + payload.len());

                packet.push(Self::PACKET_CONNECT);
                packet.extend(payload.iter());

                packet.into_boxed_slice()
            }

            Self::Handshake { payload } => {
                let mut packet = Vec::with_capacity(1 + payload.len());

                packet.push(Self::PACKET_HANDSHAKE);
                packet.extend(payload.iter());

                packet.into_boxed_slice()
            }

            Self::Segment { segment_id, data } => {
                let mut packet = Vec::with_capacity(9 + data.len());

                packet.push(Self::PACKET_SEGMENT);
                packet.extend(segment_id.to_le_bytes());
                packet.extend(data.iter());

                packet.into_boxed_slice()
            }

            Self::Accept { segment_id } => {
                let mut packet = [0; 9];

                packet[0] = Self::PACKET_ACCEPT;
                packet[1..9].copy_from_slice(&segment_id.to_le_bytes());

                Box::new(packet)
            }

            Self::Close => Box::new(Self::CLOSE)
        }
    }

    pub fn from_bytes(packet: &'packet [u8]) -> Option<Self> {
        match *packet.first()? {
            Self::PACKET_PING => Some(Self::Ping),
            Self::PACKET_PONG => Some(Self::Pong),

            Self::PACKET_CONNECT => {
                Some(Self::Connect {
                    payload: Cow::from(&packet[1..])
                })
            }

            Self::PACKET_HANDSHAKE => {
                Some(Self::Handshake {
                    payload: Cow::from(&packet[1..])
                })
            }

            Self::PACKET_SEGMENT => {
                let mut segment_id = [0; 8];

                segment_id.copy_from_slice(&packet[1..9]);

                Some(Self::Segment {
                    segment_id: u64::from_le_bytes(segment_id),
                    data: Cow::from(&packet[9..])
                })
            }

            Self::PACKET_ACCEPT => {
                let mut segment_id = [0; 8];

                segment_id.copy_from_slice(&packet[1..9]);

                Some(Self::Accept {
                    segment_id: u64::from_le_bytes(segment_id)
                })
            }

            Self::PACKET_CLOSE => Some(Self::Close),

            _ => None
        }
    }
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tunnel {
    /// Information attached to the tunnel.
    info: Box<[u8]>,

    /// Maximal size of a segment generated from the write buffer.
    max_segment_len: usize,

    /// Number of the segment which should be received from remote peer next.
    read_segment_id: u64,

    /// Buffer of bytes queued to be read from remote peer.
    read_buf: Vec<u8>,

    /// Amount of segments a socket can accept from remote peer ahead of the
    /// currently awaiting segment.
    read_ahead_len: u64,

    /// Buffer of segments accepted ahead of the current read buffer.
    read_ahead_buf: Vec<(u64, Vec<u8>)>,

    /// Number of the segment which should be sent to the remote peer next.
    write_segment_id: u64,

    /// Buffer of bytes segments queued to be sent to remote peer.
    write_segments_buf: VecDeque<Vec<u8>>,

    /// Amount of segments a socket can send to remote peer before getting
    /// accept packets for previous segments. Increasing this value can increase
    /// data uploading rate in cost of increased data loss rate.
    write_ahead_len: u64,

    /// Buffer of segment IDs that were accepted ahead of the current write
    /// buffer.
    write_ahead_buf: Vec<u64>
}

impl Tunnel {
    // Each segment must fit into a single UDP datagram which is up to 65536
    // bytes long, but some of this space will be used by the protocol itself.
    // It's recommended to keep the value at 30-60k range.
    const MAX_SEGMENT_SIZE: usize = 60000;

    /// Read information attached to the current tunnel.
    ///
    /// The information slice is provided by the connect / handshake handler
    /// during tunnel building and is not changed afterwards.
    #[inline(always)]
    pub const fn info(&self) -> &[u8] {
        &self.info
    }

    /// Maximal size of a segment generated from the write buffer.
    #[inline(always)]
    pub const fn max_segment_len(&self) -> usize {
        self.max_segment_len
    }

    /// Set maximal write segment length.
    #[inline]
    pub fn with_max_segment_len(&mut self, len: usize) -> &mut Self {
        self.max_segment_len = len;

        self
    }

    /// Amount of segments a socket can accept from remote peer ahead of the
    /// currently awaiting segment.
    ///
    /// I.e., if we currently wait for a segment with ID 5, and
    /// `read_ahead_len = 2`, then we can also accept segments with IDs 6 and 7.
    #[inline(always)]
    pub const fn read_ahead_len(&self) -> u64 {
        self.read_ahead_len
    }

    /// Set read ahead len.
    #[inline]
    pub fn with_read_ahead_len(&mut self, len: u64) -> &mut Self {
        self.read_ahead_len = len;

        self
    }

    /// Amount of segments a socket can send to remote peer before getting
    /// accept packets for previous segments. Increasing this value can increase
    /// data uploading rate in cost of increased data loss rate.
    #[inline(always)]
    pub const fn write_ahead_len(&self) -> u64 {
        self.write_ahead_len
    }

    /// Set write ahead len.
    #[inline]
    pub fn with_write_ahead_len(&mut self, len: u64) -> &mut Self {
        self.write_ahead_len = len;

        self
    }

    /// Try to read queued data from the tunnel's read buffer. Return amount of
    /// read bytes.
    ///
    /// Note that the tunnel data reading is happening in background and this
    /// method only polls data from the memory buffer from within this struct.
    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.read_buf.len());

        let tail = self.read_buf.split_off(n);

        buf[..n].copy_from_slice(&self.read_buf[..n]);

        self.read_buf = tail;

        n
    }

    /// Write data to the tunnel's write buffer.
    ///
    /// This method automatically splits input data into segments. It's
    /// recommended to provide relatively large chunks of data at once which
    /// size is multiple of roughly 60k bytes. Note that all this data will be
    /// stored in the tunnel's memory indefinitely until the remote peer accepts
    /// this data.
    pub fn write(&mut self, mut buf: Vec<u8>) {
        loop {
            let i = buf.len()
                .min(self.max_segment_len.clamp(1, Self::MAX_SEGMENT_SIZE));

            if i == 0 {
                break;
            }

            let tail = buf.split_off(i);

            self.write_segments_buf.push_back(buf);

            buf = tail;
        }
    }

    /// Get amount of buffered read bytes, i.e. total amount of bytes we can
    /// read immediately (they all are stored in memory).
    #[inline]
    pub fn read_len(&self) -> usize {
        self.read_buf.len()
    }

    /// Get amount of buffered write bytes, i.e. total amount of bytes that
    /// are stored in memory and are waiting to be sent to the remote peer.
    pub fn write_len(&self) -> usize {
        self.write_segments_buf.iter()
            .map(|segment| segment.len())
            .sum()
    }
}

/// A `Connect` packet response.
#[derive(Default, Debug, Clone, PartialEq, Eq, Hash)]
pub struct Handshake {
    /// Information attached to the `Handshake` packet sent back to the
    /// connecting peer.
    pub payload: Box<[u8]>,

    /// Information attached to the open tunnel. For example, it can be a
    /// shared secret derived from the `Connect` packet's payload.
    pub info: Box<[u8]>
}

/// A UDP socket wrapper which provides stateless TCP-like data streams.
#[derive(Debug, Clone)]
pub struct Socket {
    socket: Arc<UdpSocket>,
    peers: Arc<RwLock<HashSet<SocketAddr>>>,
    tunnels: Arc<RwLock<HashMap<SocketAddr, Mutex<Tunnel>>>>
}

impl Socket {
    /// SDTP UDP socket multicast address.
    pub const MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 0, 0, 1);

    /// Bind socket to the given address without connections and handshakes
    /// handlers.
    pub fn bind(addr: impl ToSocketAddrs) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;

        socket.join_multicast_v4(
            &Self::MULTICAST_ADDR,
            &Ipv4Addr::UNSPECIFIED
        )?;

        socket.set_multicast_loop_v4(false)?;
        socket.set_multicast_ttl_v4(4)?;

        Self::new(socket)
    }

    /// Bind socket to the given address with connections and handshakes
    /// handlers.
    pub fn bind_with(
        addr: impl ToSocketAddrs,
        connect_handler: impl Fn(&SocketAddr, &[u8]) -> Option<Handshake> + Send + 'static,
        handshake_handler: impl Fn(&SocketAddr, &[u8]) -> Option<Box<[u8]>> + Send + 'static
    ) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;

        socket.join_multicast_v4(
            &Self::MULTICAST_ADDR,
            &Ipv4Addr::UNSPECIFIED
        )?;

        socket.set_multicast_loop_v4(false)?;
        socket.set_multicast_ttl_v4(4)?;

        Self::new_with(
            socket,
            connect_handler,
            handshake_handler
        )
    }

    /// Make a socket without connection and handshakes handlers.
    #[inline]
    pub fn new(socket: UdpSocket) -> std::io::Result<Self> {
        Self::new_with(
            socket,
            |_, _| Some(Handshake::default()),
            |_, _| Some(Box::new([]))
        )
    }

    /// Make a socket with connection and handshakes handlers.
    pub fn new_with(
        socket: UdpSocket,
        connect_handler: impl Fn(&SocketAddr, &[u8]) -> Option<Handshake> + Send + 'static,
        handshake_handler: impl Fn(&SocketAddr, &[u8]) -> Option<Box<[u8]>> + Send + 'static
    ) -> std::io::Result<Self> {
        let socket = Arc::new(socket);
        let peers = Arc::new(RwLock::new(HashSet::new()));
        let tunnels = Arc::new(RwLock::new(HashMap::new()));

        // Listener thread.
        {
            let socket = socket.clone();
            let peers = peers.clone();
            let tunnels = tunnels.clone();

            std::thread::spawn(move || {
                let mut buf = [0; 65536];

                while let Ok((n, peer_addr)) = socket.recv_from(&mut buf) {
                    if let Some(packet) = Packet::from_bytes(&buf[..n]) {
                        match packet {
                            Packet::Ping => {
                                if let Ok(mut peers) = peers.write() {
                                    peers.insert(peer_addr);
                                }

                                let _ = socket.send_to(
                                    &Packet::Pong.to_bytes(),
                                    peer_addr
                                );
                            }

                            Packet::Pong => {
                                if let Ok(mut peers) = peers.write() {
                                    peers.insert(peer_addr);
                                }
                            }

                            Packet::Connect { payload } => {
                                if let Some(handshake) = connect_handler(&peer_addr, &payload) {
                                    let packet = Packet::Handshake {
                                        payload: Cow::Owned(handshake.payload.into_vec())
                                    }.to_bytes();

                                    if let Ok(mut tunnels) = tunnels.write() {
                                        tunnels.insert(
                                            peer_addr,
                                            Mutex::new(Tunnel {
                                                info: handshake.info,
                                                ..Tunnel::default()
                                            })
                                        );
                                    }

                                    let _ = socket.send_to(&packet, peer_addr);
                                }
                            }

                            Packet::Handshake { payload } => {
                                if let Some(info) = handshake_handler(&peer_addr, &payload)
                                    && let Ok(mut tunnels) = tunnels.write()
                                {
                                    tunnels.insert(
                                        peer_addr,
                                        Mutex::new(Tunnel {
                                            info,
                                            ..Tunnel::default()
                                        })
                                    );
                                }
                            }

                            Packet::Segment { segment_id, data } => {
                                if let Ok(tunnels) = tunnels.read()
                                    && let Some(tunnel) = tunnels.get(&peer_addr)
                                    && let Ok(mut tunnel) = tunnel.lock()
                                {
                                    // If we've received a segment we're waiting
                                    // for.
                                    if tunnel.read_segment_id == segment_id {
                                        // Merge its content to the read buffer
                                        // and increase waiting segment id.
                                        tunnel.read_segment_id += 1;
                                        tunnel.read_buf.extend(data.iter());

                                        // If we have some read ahead segments
                                        // stored in a buffer.
                                        while let Some(idx) = tunnel.read_ahead_buf.iter()
                                            .position(|(id, _)| id == &tunnel.read_segment_id)
                                        {
                                            // Then take its content, merge it
                                            // with the read buffer and increase
                                            // waiting segment id.
                                            let (_, buf) = tunnel.read_ahead_buf.swap_remove(idx);

                                            tunnel.read_segment_id += 1;
                                            tunnel.read_buf.extend(buf);
                                        }
                                    }

                                    // If received segment is older or the one
                                    // we've been waiting for.
                                    if segment_id <= tunnel.read_segment_id {
                                        // Notify the peer that we have all the
                                        // segments from given up to the one
                                        // we're waiting for currently.
                                        for segment_id in segment_id..tunnel.read_segment_id {
                                            let packet = Packet::Accept { segment_id };

                                            let _ = socket.send_to(
                                                &packet.to_bytes(),
                                                peer_addr
                                            );
                                        }
                                    }

                                    // Otherwise, if received segment is newer
                                    // than what we're waiting for but it can
                                    // fit into the read ahead buffer.
                                    else if segment_id > tunnel.read_segment_id
                                        && segment_id <= tunnel.read_segment_id + tunnel.read_ahead_len
                                    {
                                        // If we don't have this segment stored
                                        // yet then store it.
                                        if !tunnel.read_ahead_buf.iter()
                                            .any(|(id, _)| id == &segment_id)
                                        {
                                            tunnel.read_ahead_buf.push((
                                                segment_id,
                                                data.to_vec()
                                            ));
                                        }

                                        // Notify the peer that we've received
                                        // this segment.
                                        let packet = Packet::Accept { segment_id };

                                        let _ = socket.send_to(
                                            &packet.to_bytes(),
                                            peer_addr
                                        );
                                    }
                                }
                            }

                            Packet::Accept { segment_id } => {
                                if let Ok(tunnels) = tunnels.read()
                                    && let Some(tunnel) = tunnels.get(&peer_addr)
                                    && let Ok(mut tunnel) = tunnel.lock()
                                {
                                    // If received accept packet is for the
                                    // segment we're currently sending.
                                    if tunnel.write_segment_id == segment_id {
                                        // Remove it from the buffer and go to
                                        // the next segment.
                                        tunnel.write_segment_id += 1;
                                        tunnel.write_segments_buf.pop_front();

                                        // If we have some write ahead segment
                                        // accepts stored in a buffer.
                                        while let Some(idx) = tunnel.write_ahead_buf.iter()
                                            .position(|id| id == &tunnel.write_segment_id)
                                        {
                                            // Then shift the next write
                                            // segment index.
                                            tunnel.write_ahead_buf.swap_remove(idx);

                                            tunnel.write_segment_id += 1;
                                            tunnel.read_buf.extend(buf);
                                        }
                                    }

                                    // If received accept packet is ahead of the
                                    // segment we're trying to send, but it
                                    // fits to the write ahead buffer - then
                                    // try to store ID of accepted segment.
                                    else if segment_id > tunnel.write_segment_id
                                        && segment_id <= tunnel.write_segment_id + tunnel.write_ahead_len
                                        && !tunnel.write_ahead_buf.iter().any(|id| id == &segment_id)
                                    {
                                        tunnel.write_ahead_buf.push(segment_id);
                                    }
                                }
                            }

                            Packet::Close => {
                                if let Ok(mut tunnels) = tunnels.write() {
                                    tunnels.remove(&peer_addr);
                                }
                            }
                        }
                    }
                }
            });
        }

        // Sender thread.
        {
            let socket = socket.clone();
            let tunnels = tunnels.clone();

            std::thread::spawn(move || {
                // Don't use while let Ok(..) so that the rwlock is dropped once
                // in a while and other threads could use it.
                loop {
                    if let Ok(tunnels) = tunnels.read() {
                        // Iterate over all the available tunnels.
                        for (peer_addr, tunnel) in tunnels.iter() {
                            if let Ok(tunnel) = tunnel.lock() {
                                // Iterate over current write segment ID plus
                                // IDs of write ahead segments.
                                for (i, segment_id) in (tunnel.write_segment_id..=tunnel.write_segment_id + tunnel.write_ahead_len).enumerate() {
                                    // Check if there's a segment with such ID.
                                    let Some(segment) = tunnel.write_segments_buf.get(i) else {
                                        break;
                                    };

                                    // TODO: add send attempts counter and timer

                                    // If this segment was not accepted yet by
                                    // remote peer.
                                    if !tunnel.write_ahead_buf.contains(&segment_id) {
                                        // Then send it to the remote peer.
                                        let packet = Packet::Segment {
                                            segment_id,
                                            data: Cow::Borrowed(segment)
                                        };

                                        let _ = socket.send_to(
                                            &packet.to_bytes(),
                                            peer_addr
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        Ok(Self {
            socket,
            peers,
            tunnels
        })
    }

    /// Send connection request to a peer with an empty payload.
    #[inline]
    pub fn connect(
        &self,
        peer_addr: &SocketAddr
    ) -> std::io::Result<()> {
        self.connect_with(peer_addr, &[])
    }

    /// Send connection request to a peer with provided payload.
    pub fn connect_with(
        &self,
        peer_addr: &SocketAddr,
        payload: &[u8]
    ) -> std::io::Result<()> {
        let packet = Packet::Connect {
            payload: Cow::Borrowed(payload)
        };

        self.socket.send_to(&packet.to_bytes(), peer_addr)?;

        Ok(())
    }

    /// Get list of addresses of all the known peers.
    pub fn peers(&self) -> HashSet<SocketAddr> {
        self.peers.read()
            .map(|peers| peers.clone())
            .unwrap_or_default()
    }

    /// Check if there's a peer with provided address.
    pub fn has_peer(&self, addr: &SocketAddr) -> bool {
        self.peers.read()
            .map(|peers| peers.contains(addr))
            .unwrap_or_default()
    }

    /// Get list of addresses of all the remote peers with open data tunnel.
    pub fn tunnels(&self) -> Box<[SocketAddr]> {
        self.tunnels.read()
            .map(|tunnels| {
                tunnels.keys()
                    .copied()
                    .collect::<Box<[SocketAddr]>>()
            })
            .unwrap_or_default()
    }

    /// Check if there's an open tunnel with provided peer.
    pub fn has_tunnel(&self, peer_addr: &SocketAddr) -> bool {
        self.tunnels.read()
            .map(|tunnels| tunnels.contains_key(peer_addr))
            .unwrap_or_default()
    }

    /// Remove tunnel info and send close tunnel packet to the remote peer.
    pub fn close_tunnel(&self, peer_addr: &SocketAddr) -> std::io::Result<()> {
        self.socket.send_to(&Packet::CLOSE, peer_addr)?;

        if let Ok(mut tunnels) = self.tunnels.write() {
            tunnels.remove(peer_addr);
        }

        Ok(())
    }

    /// Keep reading the list of available tunnels until a new one appears.
    pub fn accept(&self) -> Option<SocketAddr> {
        let Ok(tunnels) = self.tunnels.read() else {
            return None;
        };

        let curr_tunnels = tunnels.keys()
            .copied()
            .collect::<HashSet<SocketAddr>>();

        drop(tunnels);

        loop {
            let Ok(tunnels) = self.tunnels.read() else {
                return None;
            };

            for peer_addr in tunnels.keys() {
                if !curr_tunnels.contains(peer_addr) {
                    return Some(*peer_addr);
                }
            }
        }
    }

    /// Try to run provided handler with a tunnel open with provided peer if it
    /// exists.
    pub fn tunnel<T>(
        &self,
        peer_addr: &SocketAddr,
        handler: impl FnOnce(&mut Tunnel) -> T
    ) -> Option<T> {
        if let Ok(tunnels) = self.tunnels.read()
            && let Some(tunnel) = tunnels.get(peer_addr)
            && let Ok(mut tunnel) = tunnel.lock()
        {
            Some(handler(&mut tunnel))
        } else {
            None
        }
    }

    /// Send ping packet to multicast group with the port used by the current
    /// UDP socket.
    pub fn announce(&self) -> std::io::Result<()> {
        self.announce_to(SocketAddr::from((
            Self::MULTICAST_ADDR,
            self.socket.local_addr()?.port()
        )))
    }

    /// Send ping packet to provided address.
    #[inline]
    pub fn announce_to(&self, addr: impl ToSocketAddrs) -> std::io::Result<()> {
        self.socket.send_to(&Packet::PING, addr)?;

        Ok(())
    }
}

#[test]
fn test() -> std::io::Result<()> {
    let addr_1 = "127.0.0.1:59381".parse::<SocketAddr>().unwrap();
    let addr_2 = "127.0.0.1:59382".parse::<SocketAddr>().unwrap();

    let socket_1 = Socket::bind(addr_1)?;
    let socket_2 = Socket::bind(addr_2)?;

    socket_1.connect(&addr_2)?;

    std::thread::sleep(std::time::Duration::from_millis(150));

    socket_1.tunnel(&addr_2, |tunnel| {
        tunnel.with_write_ahead_len(16);

        for part in ["He", "llo", ", ", "Wor", "ld!", ""] {
            tunnel.write(part.as_bytes().to_vec());
        }
    });

    std::thread::sleep(std::time::Duration::from_millis(150));

    let result = socket_2.tunnel(&addr_1, |tunnel| {
        tunnel.with_read_ahead_len(16);

        let mut buf = [0; 64];

        let n = tunnel.read(&mut buf);

        buf[..n].to_vec()
    });

    assert_eq!(result, Some(b"Hello, World!".to_vec()));

    Ok(())
}
