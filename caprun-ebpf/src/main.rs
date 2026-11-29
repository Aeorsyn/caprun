#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{HashMap, RingBuf},
    programs::XdpContext,
};
use caprun_common::FlowEvent;
use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

#[map]
static BLOCKLIST: HashMap<u32, u8> = HashMap::with_max_entries(4096, 0);

#[map]
static FLOW_RING: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[xdp]
pub fn caprun_xdp(ctx: XdpContext) -> u32 {
    match try_xdp(&ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_PASS,
    }
}

fn try_xdp(ctx: &XdpContext) -> Result<u32, ()> {
    let eth: *const EthHdr = ptr_at(ctx, 0)?;
    if unsafe { (*eth).ether_type } != EtherType::Ipv4 {
        return Ok(xdp_action::XDP_PASS);
    }
    let ip: *const Ipv4Hdr = ptr_at(ctx, EthHdr::LEN)?;
    let src_ip = unsafe { (*ip).src_addr };
    let dst_ip = unsafe { (*ip).dst_addr };

    if unsafe { BLOCKLIST.get(&src_ip) }.is_some() {
        return Ok(xdp_action::XDP_DROP);
    }

    let proto = unsafe { (*ip).proto };
    let l4_off = EthHdr::LEN + Ipv4Hdr::LEN;
    let (src_port, dst_port, tcp_flags) = match proto {
        IpProto::Tcp => {
            let tcp: *const TcpHdr = ptr_at(ctx, l4_off)?;
            let flags = unsafe {
                ((*tcp).fin() as u8)
                    | (((*tcp).syn() as u8) << 1)
                    | (((*tcp).rst() as u8) << 2)
                    | (((*tcp).ack() as u8) << 4)
            };
            (u16::from_be(unsafe { (*tcp).source }), u16::from_be(unsafe { (*tcp).dest }), flags)
        }
        IpProto::Udp => {
            let udp: *const UdpHdr = ptr_at(ctx, l4_off)?;
            (u16::from_be(unsafe { (*udp).source }), u16::from_be(unsafe { (*udp).dest }), 0)
        }
        _ => return Ok(xdp_action::XDP_PASS),
    };

    if let Some(mut entry) = FLOW_RING.reserve::<FlowEvent>(0) {
        entry.write(FlowEvent {
            ts_ns: unsafe { bpf_ktime_get_ns() },
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto: proto as u8,
            tcp_flags,
            pkt_len: (ctx.data_end() - ctx.data()) as u16,
        });
        entry.submit(0);
    }

    Ok(xdp_action::XDP_PASS)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
