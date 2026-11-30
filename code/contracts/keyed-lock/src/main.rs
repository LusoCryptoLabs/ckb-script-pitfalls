//! `keyed-lock`: a cell its owner spends by authorizing a message. args = `key (32)`.
//!
//! The toy has no signature check. A keyed hash stands in for one: the witness lock field
//! must be CKB's blake2b of `key · message`. The key sits in the args for all to read, so
//! this is not a lock to hold anything with; what it shows is what the message covers, and
//! that is the same question for a real signature. One cell of this lock per transaction,
//! and that cell is the transaction's first input: two authorizations of the same outputs,
//! each for its own cell, would otherwise be put in one transaction that pays once.
//!
//! **21, a signed message that works twice.** As first written the message is the
//! transaction's outputs, each one whole with its data: it says where the money goes and not
//! which cell pays. Whoever saw one payment spends another cell of the same owner with the
//! same outputs and the same witness, and the payment is made a second time. Fixed: the
//! message also names the cell being spent, by its out point, which exists once.
#![no_std]
#![no_main]

use blake2b_ref::Blake2bBuilder;
use ckb_std::{
    ckb_constants::Source,
    ckb_types::prelude::Entity,
    high_level::{
        load_cell, load_cell_capacity, load_cell_data, load_input, load_script, load_witness_args, QueryIter,
    },
};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();

#[repr(i8)]
enum Err {
    Encoding = 1,
    BadArgs = 2,
    /// The witness does not authorize this message.
    Unauthorized = 3,
    /// More than one cell of this lock in the transaction.
    Arity = 4,
    /// The cell is not the transaction's first input.
    NotLeading = 5,
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

fn run() -> Result<(), Err> {
    let key = load_script().map_err(|_| Err::Encoding)?.args().raw_data();
    if key.len() != 32 {
        return Err(Err::BadArgs);
    }
    if load_cell_capacity(1, Source::GroupInput).is_ok() {
        return Err(Err::Arity);
    }
    // Only one cell can be first, so no other cell of this code is spent beside it, whatever
    // its key and whichever hash names the code. Both builds: it is entry 01, not the pitfall
    // this toy shows.
    let cell = load_input(0, Source::GroupInput).map_err(|_| Err::Encoding)?;
    if cell.as_slice() != load_input(0, Source::Input).map_err(|_| Err::Encoding)?.as_slice() {
        return Err(Err::NotLeading);
    }
    let given = load_witness_args(0, Source::GroupInput)
        .map_err(|_| Err::Unauthorized)?
        .lock()
        .to_opt()
        .ok_or(Err::Unauthorized)?
        .raw_data();

    let mut h = Blake2bBuilder::new(32).personal(b"ckb-default-hash").build();
    h.update(&key);
    name_the_cell(&mut h)?;
    for (output, data) in QueryIter::new(load_cell, Source::Output).zip(QueryIter::new(load_cell_data, Source::Output)) {
        h.update(output.as_slice());
        h.update(&(data.len() as u64).to_le_bytes());
        h.update(&data);
    }
    let mut want = [0u8; 32];
    h.finalize(&mut want);
    if given[..] != want[..] {
        return Err(Err::Unauthorized);
    }
    Ok(())
}

/// The pitfall: the message does not say which cell is spent.
#[cfg(not(feature = "fixed"))]
fn name_the_cell(_h: &mut blake2b_ref::Blake2b) -> Result<(), Err> {
    Ok(())
}

/// The fix: the out point of the cell, which no other cell shares.
#[cfg(feature = "fixed")]
fn name_the_cell(h: &mut blake2b_ref::Blake2b) -> Result<(), Err> {
    let input = load_input(0, Source::GroupInput).map_err(|_| Err::Encoding)?;
    h.update(input.previous_output().as_slice());
    Ok(())
}
