// Reference vectors so the browser WOTS (TS port) can be byte-verified.
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn main() {
    let master = [1u8; 32];
    let msg = b"redacted-pq-vault wots vector";
    let leaf = wots::pubkey_leaf(&master);
    let sig = wots::sign(&master, msg);
    let rec = wots::recover_leaf(&sig, msg);
    println!("master       = {}", hex(&master));
    println!("message      = {}", String::from_utf8_lossy(msg));
    println!("pubkey_leaf  = {}", hex(&leaf));
    println!("recover_leaf = {}", hex(&rec));
    println!("sig_len      = {}", sig.len());
    println!("sig[0..32]   = {}", hex(&sig[..32]));
}
