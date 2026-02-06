//! An end-to-end example of using the SP1 SDK to generate a proof of a program that can be executed
//! or have a core proof generated.
//!
//! You can run this script using the following command:
//! ```shell
//! RUST_LOG=info cargo run --release -- --execute
//! ```
//! or
//! ```shell
//! RUST_LOG=info cargo run --release -- --prove
//! ```

use algod_client::models::Block;
use algokit_transact::Address;
use base64::{prelude::BASE64_STANDARD, Engine};
use clap::Parser;
use sp1_sdk::{include_elf, Prover, ProverClient, SP1Stdin};

/// The ELF (executable and linkable format) file for the Succinct RISC-V zkVM.
pub const PROVER_ELF: &[u8] = include_elf!("algo-txn-prover-program");

/// The arguments for the command.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(long)]
    execute: bool,

    #[arg(long)]
    prove: bool,
}

async fn get_block(min_txns: usize, max_txns: usize) -> Block {
    let algod = algod_client::AlgodClient::mainnet();
    let status = algod.get_status().await.unwrap();

    let mut round = status.last_round;
    loop {
        println!("Checking round {}", round);
        match algod.get_block(round, None).await {
            Ok(resp) => {
                let txn_count = resp.block.transactions.as_ref().map_or(0, |t| t.len());
                if txn_count >= min_txns && txn_count <= max_txns {
                    println!(
                        "Found block for round {} with {} transactions",
                        round, txn_count
                    );
                    return resp.block;
                }
            }
            Err(e) => {
                println!("Failed to get block for round {} {:#?}", round, e);
            }
        }
        round -= 1;
        if round < status.last_round - 1000 {
            panic!("Could not find suitable block within 1000 rounds");
        }
    }
}

fn main() {
    // Setup the logger.
    sp1_sdk::utils::setup_logger();
    dotenv::dotenv().ok();

    // Parse the command line arguments.
    let args = Args::parse();

    if args.execute == args.prove {
        eprintln!("Error: You must specify either --execute or --prove");
        std::process::exit(1);
    }

    let rt = tokio::runtime::Runtime::new().unwrap();

    let block = rt.block_on(get_block(2, usize::MAX));

    // Setup the prover client.
    let client = ProverClient::builder()
        .network_for(sp1_sdk::network::NetworkMode::Mainnet)
        .build();

    // Setup the inputs.
    let sender_input = block.transactions.as_ref().unwrap()[1]
        .signed_transaction
        .transaction
        .header()
        .sender
        .0;
    let mut stdin = SP1Stdin::new();
    stdin.write(&block.to_msgpack().unwrap()); // block
    stdin.write(&(1u64)); // txn_idx
    stdin.write(&sender_input); // sender
    println!("Block round: {:?}", block.round.unwrap());

    if args.execute {
        // Execute the program
        let (mut output, report) = client.execute(PROVER_ELF, &stdin).run().unwrap();
        println!("Program executed successfully.");

        // Read the output.
        let root: [u8; 32] = output.read();
        let sender: [u8; 32] = output.read();

        // Record the number of cycles executed.
        println!("Number of cycles: {}", report.total_instruction_count());
        println!("Gas used: {:?}", report.gas.unwrap());

        assert_eq!(sender, sender_input);
        assert_eq!(root, block.transactions_root_sha256.unwrap().as_slice());
        println!("Output verified successfully.");
    } else {
        let setup_start = std::time::Instant::now();
        // Setup the program for proving.
        let (pk, _) = client.setup(PROVER_ELF);
        let setup_duration = setup_start.elapsed();
        println!("Setup completed in {:?}", setup_duration);

        let prove_start = std::time::Instant::now();

        // Generate the proof
        let proof = client
            .prove(&pk, &stdin)
            .groth16()
            .run()
            .expect("failed to generate proof");

        let prove_duration = prove_start.elapsed();
        println!("Proving completed in {:?}", prove_duration);

        println!("Successfully generated proof!");

        let groth_proof = proof.proof.try_as_groth_16().expect("not a groth16 proof");

        let committed_root = proof
            .public_values
            .as_slice()
            .get(0..32)
            .expect("missing committed root in public values");

        let committed_sender = proof
            .public_values
            .as_slice()
            .get(32..64)
            .expect("missing committed sender in public values");

        let b64_root = BASE64_STANDARD.encode(committed_root);

        let committed_sender_addr = Address(committed_sender.try_into().unwrap()).as_str();

        println!("Obtained proof that {committed_sender_addr} sent a transaction in block round {} with root {b64_root}",
            block.round.unwrap()
        );

        std::fs::write("sp1_proof.hex", groth_proof.encoded_proof)
            .expect("failed to write proof to file");

        std::fs::write("sp1_inputs.hex", groth_proof.public_inputs.join(""))
            .expect("failed to write inputs to file");

        std::fs::write("sp1_vk.bin", *sp1_verifier::GROTH16_VK_BYTES)
            .expect("failed to write vk to file");

        std::fs::write(
            "meta.toml",
            format!(
                "round = {}\nroot = \"{b64_root}\"\nsender = \"{committed_sender_addr}\"",
                block.round.unwrap()
            ),
        )
        .expect("failed to write elf to file");
    }
}
