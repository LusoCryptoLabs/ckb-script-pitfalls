//! `publish-lock`: a bond its owner gets back by publishing a document. args = `owner lock
//! hash (32) · document hash (32)`. The cell opens when a cell under the owner's lock is among
//! the inputs and the witness lock field carries the document the hash commits to.
//!
//! The script runs with the default heap of `ckb-std`, 516 KB.
//!
//! **24, the largest honest input.** As first written the script takes the witness the easy
//! way: `load_witness_args`, then the lock field, then its bytes as a vector. Without `std`
//! each of those steps owns a copy of the document, and they are all alive at once. A short
//! document passes. A long one, well inside what a transaction may carry, runs the allocator
//! out of heap: the script panics and exits with -1, and the owner's bond cannot be opened by
//! the honest transaction. Fixed: the witness is loaded once and read in place through
//! `WitnessArgsReader`, which borrows.
#![no_std]
#![no_main]

use blake2b_ref::Blake2bBuilder;
use ckb_std::{
    ckb_constants::Source,
    error::SysError,
    high_level::{load_cell_lock_hash, load_script},
};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();

#[repr(i8)]
enum Err {
    Encoding = 1,
    BadArgs = 2,
    /// No cell under the owner's lock among the inputs.
    NotOwner = 3,
    /// The witness does not carry the document the args commit to.
    WrongDocument = 4,
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

fn blake2b_256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut h = Blake2bBuilder::new(32).personal(b"ckb-default-hash").build();
    h.update(bytes);
    h.finalize(&mut out);
    out
}

fn run() -> Result<(), Err> {
    let args = load_script().map_err(|_| Err::Encoding)?.args().raw_data();
    if args.len() != 64 {
        return Err(Err::BadArgs);
    }
    let (owner, committed) = (&args[..32], &args[32..]);

    let mut i = 0;
    loop {
        match load_cell_lock_hash(i, Source::Input) {
            Ok(lock) if lock[..] == *owner => break,
            Ok(_) => i += 1,
            Err(SysError::IndexOutOfBound) => return Err(Err::NotOwner),
            Err(_) => return Err(Err::Encoding),
        }
    }

    if document_hash()?[..] != *committed {
        return Err(Err::WrongDocument);
    }
    Ok(())
}

/// The pitfall: every step owns its own copy of the document.
#[cfg(not(feature = "fixed"))]
fn document_hash() -> Result<[u8; 32], Err> {
    let witness = ckb_std::high_level::load_witness_args(0, Source::GroupInput).map_err(|_| Err::Encoding)?;
    let field = witness.lock().to_opt().ok_or(Err::WrongDocument)?;
    let document = field.raw_data().to_vec();
    Ok(blake2b_256(&document))
}

/// The fix: one load, and the document read where it lies.
#[cfg(feature = "fixed")]
fn document_hash() -> Result<[u8; 32], Err> {
    use ckb_std::ckb_types::{packed::WitnessArgsReader, prelude::*};
    let witness = ckb_std::high_level::load_witness(0, Source::GroupInput).map_err(|_| Err::Encoding)?;
    let reader = WitnessArgsReader::from_slice(&witness).map_err(|_| Err::Encoding)?;
    let document = reader.lock().to_opt().ok_or(Err::WrongDocument)?.raw_data();
    Ok(blake2b_256(document))
}
