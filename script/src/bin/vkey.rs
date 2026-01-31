use sp1_sdk::{include_elf, HashableKey, Prover, ProverClient};

/// The ELF (executable and linkable format) file for the Succinct RISC-V zkVM.
pub const PROVER_ELF: &[u8] = include_elf!("algo-txn-prover-program");

fn main() {
    let prover = ProverClient::builder().cpu().build();
    let (_, vk) = prover.setup(PROVER_ELF);
    println!("{}", vk.bytes32());
}
