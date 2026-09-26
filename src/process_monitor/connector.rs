/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use std::io;
use std::os::unix::io::{AsRawFd, RawFd};
use tracing::warn;

pub const NETLINK_CONNECTOR: libc::c_int = 11;
pub const CN_IDX_PROC: u32 = 1;
pub const CN_VAL_PROC: u32 = 1;
pub const PROC_CN_MCAST_LISTEN: u32 = 1;
pub const PROC_CN_MCAST_IGNORE: u32 = 2;

pub const PROC_EVENT_NONE: u32 = 0x00000000;
pub const PROC_EVENT_FORK: u32 = 0x00000001;
pub const PROC_EVENT_EXEC: u32 = 0x00000002;
pub const PROC_EVENT_UID: u32 = 0x00000004;
pub const PROC_EVENT_GID: u32 = 0x00000040;
pub const PROC_EVENT_SID: u32 = 0x00000080;
pub const PROC_EVENT_PTRACE: u32 = 0x00000100;
pub const PROC_EVENT_COMM: u32 = 0x00000200;
pub const PROC_EVENT_COREDUMP: u32 = 0x00000400;
pub const PROC_EVENT_EXIT: u32 = 0x80000000;

/// Parsed Process Connector Event
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessEvent {
    Exec {
        pid: u32,
        tgid: u32,
    },
    Fork {
        parent_pid: u32,
        parent_tgid: u32,
        child_pid: u32,
        child_tgid: u32,
    },
    Exit {
        pid: u32,
        tgid: u32,
        exit_code: u32,
        exit_signal: u32,
    },
    Uid {
        pid: u32,
        tgid: u32,
        ruid: u32,
        euid: u32,
    },
    Other {
        what: u32,
    },
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CbId {
    idx: u32,
    val: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CnMsg {
    id: CbId,
    seq: u32,
    ack: u32,
    len: u16,
    flags: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

/// Helper wrapper for raw file descriptor closing
pub struct RawSocketFd(pub RawFd);

impl AsRawFd for RawSocketFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

impl Drop for RawSocketFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

/// Netlink Process Connector Listener on a dedicated thread
pub struct ProcConnector {
    raw: RawSocketFd,
}

impl ProcConnector {
    /// Open a new Netlink Proc Connector socket and subscribe to PROC_CN_MCAST_LISTEN
    pub fn open() -> io::Result<Self> {
        #[cfg(unix)]
        {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    NETLINK_CONNECTOR,
                )
            };

            if fd < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            sa.nl_groups = CN_IDX_PROC;
            sa.nl_pid = unsafe { libc::getpid() as u32 };

            let res = unsafe {
                libc::bind(
                    fd,
                    &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };

            if res < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err);
            }

            // Increase socket receive buffer to 2MB to minimize ENOBUFS drops under high process churn
            let rcvbuf_size: libc::c_int = 2 * 1024 * 1024;
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    &rcvbuf_size as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }

            // Send PROC_CN_MCAST_LISTEN command
            if let Err(e) = Self::send_listen_command(fd, PROC_CN_MCAST_LISTEN) {
                unsafe { libc::close(fd) };
                return Err(e);
            }

            let raw = RawSocketFd(fd);
            Ok(Self { raw })
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Netlink Proc Connector only supported on Linux",
            ))
        }
    }

    fn send_listen_command(fd: RawFd, op: u32) -> io::Result<()> {
        let nlmsg_size = std::mem::size_of::<NlMsgHdr>();
        let cnmsg_size = std::mem::size_of::<CnMsg>();
        let op_size = std::mem::size_of::<u32>();
        let total_size = nlmsg_size + cnmsg_size + op_size;

        let mut buf = vec![0u8; total_size];

        let nlhdr = NlMsgHdr {
            nlmsg_len: total_size as u32,
            nlmsg_type: libc::NLMSG_DONE as u16,
            nlmsg_flags: 0,
            nlmsg_seq: 0,
            nlmsg_pid: unsafe { libc::getpid() as u32 },
        };

        let cn_msg = CnMsg {
            id: CbId {
                idx: CN_IDX_PROC,
                val: CN_VAL_PROC,
            },
            seq: 0,
            ack: 0,
            len: op_size as u16,
            flags: 0,
        };

        unsafe {
            std::ptr::copy_nonoverlapping(
                &nlhdr as *const NlMsgHdr as *const u8,
                buf.as_mut_ptr(),
                nlmsg_size,
            );
            std::ptr::copy_nonoverlapping(
                &cn_msg as *const CnMsg as *const u8,
                buf.as_mut_ptr().add(nlmsg_size),
                cnmsg_size,
            );
            std::ptr::copy_nonoverlapping(
                &op as *const u32 as *const u8,
                buf.as_mut_ptr().add(nlmsg_size + cnmsg_size),
                op_size,
            );
        }

        let sent = unsafe { libc::send(fd, buf.as_ptr() as *const libc::c_void, buf.len(), 0) };

        if sent < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Poll the socket with a timeout and drain newly executed process PIDs
    pub fn poll_and_recv_exec_pids(
        &self,
        out_pids: &mut Vec<u32>,
        timeout_ms: i32,
    ) -> io::Result<()> {
        out_pids.clear();
        let fd = self.raw.as_raw_fd();

        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };

        let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ret <= 0 {
            return Ok(());
        }

        if (pfd.revents & libc::POLLIN) == 0 {
            return Ok(());
        }

        let mut buf = [0u8; 1024];

        // Drain all pending datagrams in a fast non-blocking loop
        loop {
            let ret = unsafe {
                libc::recv(
                    fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };

            if ret < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::ENOBUFS)
                {
                    break;
                } else if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                } else {
                    return Err(err);
                }
            } else if ret == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Netlink socket closed",
                ));
            } else {
                extract_exec_pids(&buf[..ret as usize], out_pids);
            }
        }

        Ok(())
    }

    /// Read next batch of events synchronously
    pub fn recv_events(&self, buf: &mut [u8]) -> io::Result<Vec<ProcessEvent>> {
        let fd = self.raw.as_raw_fd();

        let ret = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };

        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN)
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::ENOBUFS)
            {
                Ok(Vec::new())
            } else {
                Err(err)
            }
        } else if ret == 0 {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Netlink socket closed",
            ))
        } else {
            Ok(parse_netlink_messages(&buf[..ret as usize]))
        }
    }
}

/// Fast in-place extraction of EXEC PIDs from Netlink buffer without allocations
pub fn extract_exec_pids(buf: &[u8], out_pids: &mut Vec<u32>) {
    let mut offset = 0;
    let nlmsg_hdr_len = std::mem::size_of::<NlMsgHdr>();
    let cn_msg_hdr_len = std::mem::size_of::<CnMsg>();

    while offset + nlmsg_hdr_len <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
        let nlmsg_type = u16::from_ne_bytes(buf[offset + 4..offset + 6].try_into().unwrap());

        if nlmsg_len < nlmsg_hdr_len || offset + nlmsg_len > buf.len() {
            break;
        }

        if nlmsg_type == libc::NLMSG_NOOP as u16 {
            offset += nlmsg_len.div_ceil(4) * 4;
            continue;
        }
        if nlmsg_type == libc::NLMSG_ERROR as u16 {
            break;
        }

        let payload_offset = offset + nlmsg_hdr_len;
        if payload_offset + cn_msg_hdr_len <= offset + nlmsg_len {
            let cn_idx =
                u32::from_ne_bytes(buf[payload_offset..payload_offset + 4].try_into().unwrap());
            let cn_val = u32::from_ne_bytes(
                buf[payload_offset + 4..payload_offset + 8]
                    .try_into()
                    .unwrap(),
            );
            let cn_data_len = u16::from_ne_bytes(
                buf[payload_offset + 16..payload_offset + 18]
                    .try_into()
                    .unwrap(),
            ) as usize;

            if cn_idx == CN_IDX_PROC && cn_val == CN_VAL_PROC {
                let proc_data_offset = payload_offset + cn_msg_hdr_len;
                if proc_data_offset + cn_data_len <= offset + nlmsg_len && cn_data_len >= 24 {
                    let proc_payload = &buf[proc_data_offset..proc_data_offset + cn_data_len];
                    if let Ok(what_bytes) = proc_payload[0..4].try_into() {
                        let what = u32::from_ne_bytes(what_bytes);
                        if what == PROC_EVENT_EXEC {
                            if let Ok(pid_bytes) = proc_payload[16..20].try_into() {
                                let pid = i32::from_ne_bytes(pid_bytes) as u32;
                                if pid > 0 {
                                    out_pids.push(pid);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Align to 4-byte boundary (NLMSG_ALIGN)
        offset += nlmsg_len.div_ceil(4) * 4;
    }
}

/// Parse Netlink buffer containing one or more messages into ProcessEvents
pub fn parse_netlink_messages(buf: &[u8]) -> Vec<ProcessEvent> {
    let mut events = Vec::new();
    let mut offset = 0;

    let nlmsg_hdr_len = std::mem::size_of::<NlMsgHdr>();
    let cn_msg_hdr_len = std::mem::size_of::<CnMsg>();

    while offset + nlmsg_hdr_len <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
        let nlmsg_type = u16::from_ne_bytes(buf[offset + 4..offset + 6].try_into().unwrap());

        if nlmsg_len < nlmsg_hdr_len || offset + nlmsg_len > buf.len() {
            break;
        }

        if nlmsg_type == libc::NLMSG_NOOP as u16 {
            offset += nlmsg_len.div_ceil(4) * 4;
            continue;
        }
        if nlmsg_type == libc::NLMSG_ERROR as u16 {
            warn!("Netlink received NLMSG_ERROR message");
            break;
        }

        let payload_offset = offset + nlmsg_hdr_len;
        if payload_offset + cn_msg_hdr_len <= offset + nlmsg_len {
            let cn_idx =
                u32::from_ne_bytes(buf[payload_offset..payload_offset + 4].try_into().unwrap());
            let cn_val = u32::from_ne_bytes(
                buf[payload_offset + 4..payload_offset + 8]
                    .try_into()
                    .unwrap(),
            );
            let cn_data_len = u16::from_ne_bytes(
                buf[payload_offset + 16..payload_offset + 18]
                    .try_into()
                    .unwrap(),
            ) as usize;

            if cn_idx == CN_IDX_PROC && cn_val == CN_VAL_PROC {
                let proc_data_offset = payload_offset + cn_msg_hdr_len;
                if proc_data_offset + cn_data_len <= offset + nlmsg_len && cn_data_len >= 16 {
                    if let Some(event) =
                        parse_proc_event(&buf[proc_data_offset..proc_data_offset + cn_data_len])
                    {
                        events.push(event);
                    }
                }
            }
        }

        // Align to 4-byte boundary (NLMSG_ALIGN)
        offset += nlmsg_len.div_ceil(4) * 4;
    }

    events
}

/// Parse binary `proc_event` payload
pub fn parse_proc_event(payload: &[u8]) -> Option<ProcessEvent> {
    if payload.len() < 16 {
        return None;
    }

    let what = u32::from_ne_bytes(payload[0..4].try_into().ok()?);
    let _cpu = u32::from_ne_bytes(payload[4..8].try_into().ok()?);
    let _timestamp_ns = u64::from_ne_bytes(payload[8..16].try_into().ok()?);

    let event_data = &payload[16..];

    match what {
        PROC_EVENT_EXEC => {
            if event_data.len() < 8 {
                return None;
            }
            let pid = i32::from_ne_bytes(event_data[0..4].try_into().ok()?) as u32;
            let tgid = i32::from_ne_bytes(event_data[4..8].try_into().ok()?) as u32;
            Some(ProcessEvent::Exec { pid, tgid })
        }
        PROC_EVENT_FORK => {
            if event_data.len() < 16 {
                return None;
            }
            let parent_pid = i32::from_ne_bytes(event_data[0..4].try_into().ok()?) as u32;
            let parent_tgid = i32::from_ne_bytes(event_data[4..8].try_into().ok()?) as u32;
            let child_pid = i32::from_ne_bytes(event_data[8..12].try_into().ok()?) as u32;
            let child_tgid = i32::from_ne_bytes(event_data[12..16].try_into().ok()?) as u32;
            Some(ProcessEvent::Fork {
                parent_pid,
                parent_tgid,
                child_pid,
                child_tgid,
            })
        }
        PROC_EVENT_EXIT => {
            if event_data.len() < 16 {
                return None;
            }
            let pid = i32::from_ne_bytes(event_data[0..4].try_into().ok()?) as u32;
            let tgid = i32::from_ne_bytes(event_data[4..8].try_into().ok()?) as u32;
            let exit_code = u32::from_ne_bytes(event_data[8..12].try_into().ok()?);
            let exit_signal = u32::from_ne_bytes(event_data[12..16].try_into().ok()?);
            Some(ProcessEvent::Exit {
                pid,
                tgid,
                exit_code,
                exit_signal,
            })
        }
        PROC_EVENT_UID => {
            if event_data.len() < 16 {
                return None;
            }
            let pid = i32::from_ne_bytes(event_data[0..4].try_into().ok()?) as u32;
            let tgid = i32::from_ne_bytes(event_data[4..8].try_into().ok()?) as u32;
            let ruid = u32::from_ne_bytes(event_data[8..12].try_into().ok()?);
            let euid = u32::from_ne_bytes(event_data[12..16].try_into().ok()?);
            Some(ProcessEvent::Uid {
                pid,
                tgid,
                ruid,
                euid,
            })
        }
        other => Some(ProcessEvent::Other { what: other }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_event_exec() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&PROC_EVENT_EXEC.to_ne_bytes()); // what
        payload.extend_from_slice(&0u32.to_ne_bytes()); // cpu
        payload.extend_from_slice(&123456789u64.to_ne_bytes()); // timestamp_ns
        payload.extend_from_slice(&1001i32.to_ne_bytes()); // process_pid
        payload.extend_from_slice(&1001i32.to_ne_bytes()); // process_tgid

        let event = parse_proc_event(&payload).expect("should parse exec event");
        assert_eq!(
            event,
            ProcessEvent::Exec {
                pid: 1001,
                tgid: 1001
            }
        );
    }

    #[test]
    fn test_parse_proc_event_fork() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&PROC_EVENT_FORK.to_ne_bytes());
        payload.extend_from_slice(&1u32.to_ne_bytes());
        payload.extend_from_slice(&999999u64.to_ne_bytes());
        payload.extend_from_slice(&500i32.to_ne_bytes()); // parent_pid
        payload.extend_from_slice(&500i32.to_ne_bytes()); // parent_tgid
        payload.extend_from_slice(&501i32.to_ne_bytes()); // child_pid
        payload.extend_from_slice(&501i32.to_ne_bytes()); // child_tgid

        let event = parse_proc_event(&payload).expect("should parse fork event");
        assert_eq!(
            event,
            ProcessEvent::Fork {
                parent_pid: 500,
                parent_tgid: 500,
                child_pid: 501,
                child_tgid: 501,
            }
        );
    }

    #[test]
    fn test_parse_proc_event_exit() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&PROC_EVENT_EXIT.to_ne_bytes());
        payload.extend_from_slice(&0u32.to_ne_bytes());
        payload.extend_from_slice(&123u64.to_ne_bytes());
        payload.extend_from_slice(&777i32.to_ne_bytes()); // pid
        payload.extend_from_slice(&777i32.to_ne_bytes()); // tgid
        payload.extend_from_slice(&0u32.to_ne_bytes()); // exit_code
        payload.extend_from_slice(&9u32.to_ne_bytes()); // exit_signal

        let event = parse_proc_event(&payload).expect("should parse exit event");
        assert_eq!(
            event,
            ProcessEvent::Exit {
                pid: 777,
                tgid: 777,
                exit_code: 0,
                exit_signal: 9,
            }
        );
    }

    #[test]
    fn test_parse_netlink_messages_full_packet() {
        let mut proc_payload = Vec::new();
        proc_payload.extend_from_slice(&PROC_EVENT_EXEC.to_ne_bytes());
        proc_payload.extend_from_slice(&0u32.to_ne_bytes());
        proc_payload.extend_from_slice(&12345u64.to_ne_bytes());
        proc_payload.extend_from_slice(&8888i32.to_ne_bytes());
        proc_payload.extend_from_slice(&8888i32.to_ne_bytes());

        let cn_hdr_len = std::mem::size_of::<CnMsg>();
        let nlmsg_hdr_len = std::mem::size_of::<NlMsgHdr>();
        let total_len = nlmsg_hdr_len + cn_hdr_len + proc_payload.len();

        let mut buf = Vec::new();
        // NlMsgHdr
        buf.extend_from_slice(&(total_len as u32).to_ne_bytes());
        buf.extend_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes()); // flags
        buf.extend_from_slice(&0u32.to_ne_bytes()); // seq
        buf.extend_from_slice(&1u32.to_ne_bytes()); // pid

        // CnMsg
        buf.extend_from_slice(&CN_IDX_PROC.to_ne_bytes()); // idx
        buf.extend_from_slice(&CN_VAL_PROC.to_ne_bytes()); // val
        buf.extend_from_slice(&0u32.to_ne_bytes()); // seq
        buf.extend_from_slice(&0u32.to_ne_bytes()); // ack
        buf.extend_from_slice(&(proc_payload.len() as u16).to_ne_bytes()); // len
        buf.extend_from_slice(&0u16.to_ne_bytes()); // flags

        // Payload
        buf.extend_from_slice(&proc_payload);

        let events = parse_netlink_messages(&buf);
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0],
            ProcessEvent::Exec {
                pid: 8888,
                tgid: 8888
            }
        );

        let mut extracted = Vec::new();
        extract_exec_pids(&buf, &mut extracted);
        assert_eq!(extracted, vec![8888]);
    }
}
