#![no_std]

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub enum EventType {
    ProcessExec,
    ProcessExit,
    OpenFile,
    WriteFile,
    ReadFile,
    TCPConnect,
    TCPSend,
    TCPRecieve,
}

#[repr(C)]
pub struct DataEvent {
    pub event_type: EventType,
    pub pid: u32,
    pub tgid: u32,
    pub p_pid: u32,
    pub p_tgid: u32,
    pub uid: u32,
    pub gid: u32,
    pub fd: u64,
    pub buf_len: usize,
    pub buf: [u8; 256],
    pub duration: u64,
}
