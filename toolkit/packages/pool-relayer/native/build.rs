use std::{env,fs,path::PathBuf};
fn function(s: &str, name: &str) -> String {
    let a=s.find(&format!("fn {name}(" )).expect(name);
    let start=s[a..].find('{').unwrap()+a;
    let mut depth=0;
    for (i,b) in s.bytes().enumerate().skip(start) {
        if b==b'{' {depth+=1;} else if b==b'}' {depth-=1;if depth==0 {return s[a..=i].into();}}
    }
    panic!("unclosed function");
}
fn main() {
    assert!(std::process::Command::new("bash").arg("../scripts/check-pin.sh").status().expect("pin guard").success(), "pool source/ELF pin mismatch");
    println!("cargo:rerun-if-changed=../scripts/check-pin.sh");
    let path="../../../../pool/pool/program/src/lifecycle.rs";
    println!("cargo:rerun-if-changed={path}");
    let s=fs::read_to_string(path).unwrap();
    let mut code=String::from("type ProgramResult=Result<(),()>;type ProgramError=(); const OVF:()=(); fn check(_:u32,b:bool)->ProgramResult {if b {Ok(())} else {Err(())}}\n#[derive(Debug,Clone,Copy,PartialEq)] enum Kind {TopUp,DirectExit,RelayedExit,FeeOnly}\n");
    for name in ["G_ZERO_SPEND","G_BELOW_MIN_EXIT","G_TOPUP_RECIPIENT","G_EXIT_COST","G_EXIT_RENT","G_FEE_ONLY_RANGE"] {code+=&format!("const {name}:u32=0;\n");}
    for name in ["classify","require_payable","charged","covers_k","fee_only_range","birth_ok"] {code+=&function(&s,name);code.push('\n');}
    code+=r#"
pub fn table() {
 let p=[1u8;32];let f=[2u8;32];let r=[3u8;32];
 // rent0 = rent-exempt minimum of an empty account (getMinimumBalanceForRentExemption(0)), as op 43 reads it from Rent.
 let rent0:u64=890_880;
 for sign in [0,1] {for (ri,recipient) in [&p,&f,&r].iter().enumerate() {
 let k=classify(sign,*recipient,&p,&f);
 for fee in [0,1,100_000,u64::MAX] {for kmax in [0,1,1_600_560,u64::MAX] {
 let mut amounts=vec![0,1,fee,fee.saturating_sub(1),fee.saturating_add(1),u64::MAX];
 if let Some(sum)=fee.checked_add(kmax) {amounts.extend([sum,sum.saturating_sub(1),sum.saturating_add(1)]);}
 if let Some(sum)=fee.checked_add(kmax).and_then(|s| s.checked_add(rent0)) {amounts.extend([sum,sum.saturating_sub(1),sum.saturating_add(1)]);}
 for amount in amounts {
 println!("{sign},{ri},{fee},{kmax},{amount},{k:?},{},{},{rent0}",charged(k,fee),birth_ok(k,amount,fee,kmax,rent0,*recipient,&p).is_ok());
 }
 }}
 }}
}
"#;
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("money.rs"),code).unwrap();
}
