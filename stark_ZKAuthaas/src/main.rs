use std::env;
use std::fs;
use serde_json::{json, Value};
 
mod stark_winter;
 
fn main() {
    let args: Vec<String> = env::args().collect();
 
    if args.len() < 3 {
        eprintln!("Usage: stark_project_v4 proof <num_proofs>");
        std::process::exit(1);
    }
 
    match args[1].as_str() {
        "proof" => {
            let num_proofs: usize = args[2].parse().unwrap_or_else(|_| {
                eprintln!("Error: num_proofs must be a positive integer");
                std::process::exit(1);
            });
 
            // อ่าน input.json
            let input_path = "inputs/input.json";
            let input_str = fs::read_to_string(input_path).unwrap_or_else(|_| {
                eprintln!("Error: cannot read {}", input_path);
                std::process::exit(1);
            });
 
            let input: Value = serde_json::from_str(&input_str).unwrap_or_else(|_| {
                eprintln!("Error: invalid JSON in {}", input_path);
                std::process::exit(1);
            });
 
            // Parse inputs — sk/r เป็น BigInt ต้อง mod เป็น u64
            let sk: u64 = input["sk"].as_str().unwrap_or("0")
                .parse::<u128>().unwrap_or(0) as u64;
            let r: u64 = input["r"].as_str().unwrap_or("0")
                .parse::<u128>().unwrap_or(0) as u64;
            let domain_id: u64 = input["domainID"].as_str().unwrap_or("111222333")
                .parse::<u64>().unwrap_or(111222333);
            let challenge: u64 = input["challenge"].as_str().unwrap_or("444555666")
                .parse::<u64>().unwrap_or(444555666);
 
            let (proof_ms, verify_ms) = stark_winter::run_stark_batch(
                num_proofs, sk, r, domain_id, challenge
            );
 
            println!("{}", json!({
                "num_proofs": num_proofs,
                "proof_time_ms": proof_ms,
                "verify_time_ms": verify_ms
            }));
        }
        _ => {
            eprintln!("Unknown command. Use: proof <num_proofs>");
            std::process::exit(1);
        }
    }
}