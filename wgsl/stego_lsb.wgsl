// Intel Iris Xe WGSL Compute Kernel: Parallel LSB Transition & Pair-of-Values Histogram
@group(0) @binding(0) var<storage, read> input_bytes: array<u32>;
@group(0) @binding(1) var<storage, read_write> hist_bins: array<atomic<u32>>;
@group(0) @binding(2) var<storage, read_write> lsb_stats: array<atomic<u32>>; // [0]=ones, [1]=transitions, [2]=total

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let idx = gid.x;
    if (idx >= arrayLength(&input_bytes)) {
        return;
    }
    let word = input_bytes[idx];
    var prev_lsb: u32 = word & 1u;
    for (var s: u32 = 0u; s < 4u; s = s + 1u) {
        let b = (word >> (s * 8u)) & 0xFFu;
        atomicAdd(&hist_bins[b], 1u);
        let lsb = b & 1u;
        atomicAdd(&lsb_stats[0], lsb);
        if (s > 0u && lsb != prev_lsb) {
            atomicAdd(&lsb_stats[1], 1u);
        }
        prev_lsb = lsb;
        atomicAdd(&lsb_stats[2], 1u);
    }
}
