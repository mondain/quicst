use std::collections::BTreeMap;
use std::task::Poll;

use kuic::VarInt;
use kuic::connection::Connection;
use kuic::endpoint::ConnectionHandle;
use kuic::stream::{Dir, Id as StreamId};
use quicst_harness::Node;

use crate::{CHUNK, ZEROS, waiter};

struct Request {
    header: [u8; 8],
    header_len: usize,
    response: Option<u64>,
    got_fin: bool,
    sent: u64,
}

/// Serves batch requests on every accepted connection.
#[derive(Default)]
pub struct Server {
    conns: BTreeMap<ConnectionHandle, BTreeMap<StreamId, Request>>,
    /// Requests fully answered, for tests and reporting.
    pub completed: u64,
    /// Streams reset because they asked for an unsupported extension.
    pub unsupported: u64,
    /// Streams reset because the client finished them before sending the 8-byte header.
    pub malformed: u64,
}

impl Server {
    pub fn new() -> Self {
        Self::default()
    }

    /// Serve a connection the caller already took from [`Node::take_accepted`].
    pub fn adopt(&mut self, handle: ConnectionHandle) {
        self.conns.entry(handle).or_default();
    }

    /// Advance every connection; returns true if anything happened.
    pub fn step(&mut self, node: &mut Node) -> bool {
        let mut progress = false;
        for handle in node.take_accepted() {
            self.conns.entry(handle).or_default();
            progress = true;
        }
        let mut gone = Vec::new();
        for (&handle, reqs) in self.conns.iter_mut() {
            let Some(conn) = node.connection(handle) else {
                gone.push(handle);
                continue;
            };
            if conn.error().is_some() {
                gone.push(handle);
                continue;
            }
            progress |= serve(
                conn,
                reqs,
                &mut self.completed,
                &mut self.unsupported,
                &mut self.malformed,
            );
        }
        for h in gone {
            self.conns.remove(&h);
        }
        progress
    }
}

fn serve(
    conn: &mut Connection,
    reqs: &mut BTreeMap<StreamId, Request>,
    completed: &mut u64,
    unsupported: &mut u64,
    malformed: &mut u64,
) -> bool {
    let w = waiter();
    let mut progress = false;
    while let Poll::Ready(Ok(id)) = conn.streams().poll_accept(&w, Dir::Bi) {
        reqs.insert(
            id,
            Request {
                header: [0; 8],
                header_len: 0,
                response: None,
                got_fin: false,
                sent: 0,
            },
        );
        progress = true;
    }

    let mut done = Vec::new();
    for (&id, req) in reqs.iter_mut() {
        // Read everything available: header first, then discard post data.
        if !req.got_fin {
            let mut recv = conn.recv_stream(id);
            loop {
                match recv.poll_lease(&w, 1) {
                    Poll::Ready(Ok(mut lease)) => {
                        use bytes::Buf;
                        while lease.has_remaining() {
                            let chunk = lease.chunk();
                            let n = chunk.len();
                            if req.header_len < 8 {
                                let take = (8 - req.header_len).min(n);
                                req.header[req.header_len..req.header_len + take]
                                    .copy_from_slice(&chunk[..take]);
                                req.header_len += take;
                                lease.advance(take);
                            } else {
                                lease.advance(n);
                            }
                        }
                        progress = true;
                        req.got_fin = lease.is_fin();
                        recv.release(lease);
                        if req.header_len == 8 && req.response.is_none() {
                            req.response = Some(u64::from_be_bytes(req.header));
                        }
                        if req.got_fin {
                            break;
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        done.push(id);
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }
        if done.last() == Some(&id) {
            continue;
        }
        if req.got_fin && req.header_len < 8 {
            // FIN before the request header is complete: reject instead of waiting forever.
            let _ = conn.send_stream(id).reset(VarInt::from_u32(2));
            *malformed += 1;
            done.push(id);
            continue;
        }

        let Some(response) = req.response else {
            continue;
        };
        if response >> 32 >= 0xFFFF_FFFD && response >> 32 != 0xFFFF_FFFF {
            // picoquic media/datagram extension: not supported here.
            let _ = conn.send_stream(id).reset(VarInt::from_u32(1));
            *unsupported += 1;
            done.push(id);
            continue;
        }
        if !req.got_fin {
            continue;
        }
        let mut send = conn.send_stream(id);
        while req.sent < response {
            let n = ((response - req.sent).min(CHUNK as u64)) as usize;
            let mut data = &ZEROS[..n];
            match send.poll_write(&w, &mut data) {
                Poll::Ready(Ok(0)) | Poll::Pending => break,
                Poll::Ready(Ok(k)) => {
                    req.sent += k as u64;
                    progress = true;
                }
                Poll::Ready(Err(_)) => {
                    done.push(id);
                    break;
                }
            }
        }
        if done.last() != Some(&id) && req.sent == response {
            let _ = send.finish();
            send.release();
            *completed += 1;
            done.push(id);
            progress = true;
        }
    }
    for id in done {
        reqs.remove(&id);
    }
    progress
}
