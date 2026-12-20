//! Off-chain verifier for the relayer: runs the program's own checks on one spend before any fee is paid.
//! Same crate and the same sequence as the program: setup stages 0..7 over the input bytes (with the progress
//! re-encoded between stages, as the progress account holds it), the setup re-encoded into the session frame,
//! then op 23 full queries or five op 25 seals followed by 42 op 24 bottom queries. Prints one JSON line; exit 0 accepts, 1 refuses.
//!
//! stdin: program_id[32] | u32 len | setup_input | u32 n | n x (u32 len | query payload)   (all u32 little-endian)
use std::io::{Read, Write};
use p3_field::PrimeField32;
use pool_stmt::{binwire, packed, setup, streaming, wire};

fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], String> {
    if b.len() < n { return Err("input cut short".into()); }
    let (h, t) = b.split_at(n);
    *b = t;
    Ok(h)
}
fn u32le(b: &mut &[u8]) -> Result<usize, String> { Ok(u32::from_le_bytes(take(b, 4)?.try_into().unwrap()) as usize) }

fn verify(mut b: &[u8]) -> Result<Vec<u32>, (String, String)> {
    let e = |stage: &str| { let s = stage.to_string(); move |m: &str| (s.clone(), m.to_string()) };
    let pid: [u8; 32] = take(&mut b, 32).map_err(|m| ("input".to_string(), m))?.try_into().unwrap();
    let n = u32le(&mut b).map_err(|m| ("input".to_string(), m))?;
    if n == 0 || n > setup::MAX_INPUT_BYTES { return Err(("input".into(), "setup input size".into())); }
    let input = take(&mut b, n).map_err(|m| ("input".to_string(), m))?.to_vec();
    let nq = u32le(&mut b).map_err(|m| ("input".to_string(), m))?;
    if ![28, 33, 42, 47].contains(&nq) { return Err(("input".into(), "expected 28/42 full queries or 5 seals + 28/42 bottom queries".into())); }
    let capped = nq == 33 || nq == 47;
    let mq = if capped { nq - 5 } else { nq };
    let mut queries = Vec::with_capacity(nq);
    for _ in 0..nq {
        let l = u32le(&mut b).map_err(|m| ("input".to_string(), m))?;
        queries.push(take(&mut b, l).map_err(|m| ("input".to_string(), m))?.to_vec());
    }
    if !b.is_empty() { return Err(("input".into(), "trailing bytes".into())); }

    // Public values the program reads at attach (op 39). 49 values, as the program requires.
    let statement = binwire::decode_input(&input).map_err(e("decode-input"))?;
    if statement.public.len() != 49 { return Err(("decode-input".into(), "public values != 49".into())); }
    let public: Vec<u32> = statement.public.iter().map(|v| v.as_canonical_u32()).collect();

    let mut progress = setup::Progress::empty();
    let mut out = None;
    for stage in 0u8..8 {
        let r = setup::advance_with_queries_for(&mut progress, &input, stage, mq, &pid).map_err(e(&format!("setup-{stage}")))?;
        let frame = wire::encode(&binwire::encode_progress(&progress), setup::PROGRESS_BYTES).map_err(e("progress-frame"))?;
        progress = binwire::decode_progress(wire::decode(&frame, setup::PROGRESS_BYTES).map_err(e("progress-frame"))?).map_err(e("progress-frame"))?;
        if r.is_some() { out = r; }
    }
    let setup_v = out.ok_or_else(|| ("setup-7".to_string(), "no setup produced".to_string()))?;
    if progress.phase != 8 { return Err(("setup-7".into(), "phase != 8".into())); }
    let frame = wire::encode(&binwire::encode_setup(&setup_v), streaming::SETUP_FRAME_BYTES).map_err(e("setup-frame"))?;
    let s: streaming::Setup = binwire::decode_setup(wire::decode(&frame, streaming::SETUP_FRAME_BYTES).map_err(e("setup-frame"))?).map_err(e("setup-frame"))?;
    if !capped {
        for (q, payload) in queries.iter().enumerate() {
            let stage = format!("op23-{q}");
            let query = packed::decode(payload).map_err(e(&stage))?;
            s.verify_query(q, &query).map_err(e(&stage))?;
        }
    } else {
        let mut caps = vec![[[0u8; 32]; 5]; mq];
        for t in 0..5 {
            let bytes = &queries[t];
            if bytes.len() % 32 != 0 { return Err(("op25".into(), "unaligned seal".into())); }
            let hashes: Vec<[u8;32]> = bytes.chunks_exact(32).map(|h| h.try_into().unwrap()).collect();
            let nodes = s.seal_cap(t, streaming::CAP_DEPTH, &hashes).map_err(e("op25"))?;
            for q in 0..mq { caps[q][t] = nodes[q]; }
        }
        for q in 0..mq {
            let stage = format!("op24-{q}");
            let query = packed::decode(&queries[5+q]).map_err(e(&stage))?;
            s.verify_query_capped(q, &query, streaming::CAP_DEPTH, &caps[q]).map_err(e(&stage))?;
        }
    }
    Ok(public)
}

mod money { include!(concat!(env!("OUT_DIR"), "/money.rs")); }
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--money") { money::table(); return; }
    if std::env::args().nth(1).as_deref() == Some("--domain") {
        let genesis = core::str::from_utf8(pool_stmt::CLUSTER_GENESIS_HASH).expect("ascii genesis");
        println!("{{\"cluster\":{:?},\"genesis\":{:?}}}", pool_stmt::CLUSTER_NAME, genesis);
        return;
    }

    let mut buf = Vec::new();
    let line = match std::io::stdin().take(1_048_577).read_to_end(&mut buf).map_err(|e| ("input".to_string(), e.to_string())).and_then(|_| verify(&buf)) {
        Ok(p) => format!("{{\"ok\":true,\"public\":[{}]}}", p.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",")),
        Err((stage, m)) => format!("{{\"ok\":false,\"stage\":{:?},\"error\":{:?}}}", stage, m),
    };
    let ok = line.starts_with("{\"ok\":true");
    let _ = writeln!(std::io::stdout(), "{line}");
    std::process::exit(if ok { 0 } else { 1 });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_envelope() {
        for n in 0..40 { assert!(verify(&vec![0;n]).is_err()); }
        let mut input=vec![0u8;32];input.extend(1u32.to_le_bytes());input.push(0xb1);
        for count in [0u32, 1, 20, 22, 32, 43, 48, u32::MAX] {
            let mut b=input.clone();b.extend(count.to_le_bytes());
            assert_eq!(verify(&b).unwrap_err().0,"input");
        }
    }
}
