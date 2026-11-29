#![no_std]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowEvent {
    pub ts_ns: u64,
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub tcp_flags: u8,
    pub pkt_len: u16,
}
