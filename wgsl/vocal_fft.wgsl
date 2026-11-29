// Intel Iris Xe WGSL Compute Kernel: Parallel Frame Energy, ZCR & Vocoder Band-Ratio Forensics
@group(0) @binding(0) var<storage, read> pcm_samples: array<f32>;
@group(0) @binding(1) var<storage, read_write> frame_metrics: array<vec4<f32>>; // x=rms, y=zcr, z=high_diff, w=peak

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let frame_idx = gid.x;
    let frame_len: u32 = 256u;
    let start = frame_idx * frame_len;
    let total = arrayLength(&pcm_samples);
    if (start + frame_len > total) {
        return;
    }

    var sum_sq: f32 = 0.0;
    var zcr: f32 = 0.0;
    var diff_sq: f32 = 0.0;
    var peak: f32 = 0.0;
    var prev: f32 = pcm_samples[start];

    for (var i: u32 = 0u; i < frame_len; i = i + 1u) {
        let s = pcm_samples[start + i];
        sum_sq = sum_sq + s * s;
        let a = abs(s);
        if (a > peak) { peak = a; }
        if (i > 0u) {
            if ((s >= 0.0 && prev < 0.0) || (s < 0.0 && prev >= 0.0)) {
                zcr = zcr + 1.0;
            }
            let d = s - prev;
            diff_sq = diff_sq + d * d;
        }
        prev = s;
    }

    let n = f32(frame_len);
    frame_metrics[frame_idx] = vec4<f32>(
        sqrt(sum_sq / n),
        zcr / n,
        sqrt(diff_sq / n),
        peak
    );
}
