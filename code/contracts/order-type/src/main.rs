//! `order-type`: an offer anyone may fill. The cell sits under a lock that opens for anyone
//! and carries `data = owner lock hash (32) · price (8, little-endian shannons)`. Filling it
//! consumes the cell and pays its owner the price in plain cells; what the cell holds is what
//! the filler buys. The order is the transaction's first input, so two orders never share a
//! transaction and one payment answers one order (entry 01).
//!
//! **19, a payee read from a witness nobody signs.** As first written the owner to pay is
//! read from the witness of the order's input (the `input_type` field), where the filling
//! application puts it. The order's lock opens for anyone and signs nothing, so nothing
//! covers that field: whoever builds the fill writes their own lock hash there, pays
//! themselves, and takes the cell for nothing. Fixed: the owner comes from the cell's data,
//! which only its creator wrote.
#![no_std]
#![no_main]

use ckb_std::{
    ckb_constants::Source,
    ckb_types::prelude::*,
    error::SysError,
    high_level::{load_cell_capacity, load_cell_data, load_cell_lock_hash, load_cell_type, load_input},
    syscalls,
};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();

#[repr(i8)]
enum Err {
    Encoding = 1,
    BadData = 2,
    /// The owner's plain outputs do not reach the price.
    Unpaid = 3,
    /// An order is filled whole: one order in, none out.
    Arity = 4,
    /// The order is not the transaction's first input. One order per transaction, so that
    /// one payment answers one order (entry 01).
    NotLeading = 5,
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

fn run() -> Result<(), Err> {
    let data = match load_cell_data(0, Source::GroupInput) {
        Ok(d) => d,
        // No order among the inputs: one is being placed, and anyone may place one.
        Err(SysError::IndexOutOfBound) => return Ok(()),
        Err(_) => return Err(Err::Encoding),
    };
    if load_cell_capacity(1, Source::GroupInput).is_ok() || load_cell_capacity(0, Source::GroupOutput).is_ok() {
        return Err(Err::Arity);
    }
    if data.len() != 40 {
        return Err(Err::BadData);
    }
    leading_input()?;
    let price = u64::from_le_bytes(data[32..40].try_into().map_err(|_| Err::BadData)?);
    let owner = payee(&data)?;

    // What the owner gets: cells under their lock with no type and no data (entry 02).
    let mut paid: u64 = 0;
    let mut k = 0;
    loop {
        let lock = match load_cell_lock_hash(k, Source::Output) {
            Ok(l) => l,
            Err(SysError::IndexOutOfBound) => break,
            Err(_) => return Err(Err::Encoding),
        };
        let plain = load_cell_type(k, Source::Output).map_err(|_| Err::Encoding)?.is_none()
            && syscalls::load_cell_data(&mut [], 0, k, Source::Output).is_ok();
        if plain && lock == owner {
            paid = paid.saturating_add(load_cell_capacity(k, Source::Output).map_err(|_| Err::Encoding)?);
        }
        k += 1;
    }
    if paid < price {
        return Err(Err::Unpaid);
    }
    Ok(())
}

/// The order is the transaction's first input. Only one cell can be first, so no second
/// order is filled beside it, whatever its args and whether it names this code by its data
/// hash or by its type hash: counting the inputs that carry "this code" sees one of the two.
/// Both builds: it is entry 01, not the pitfall this toy shows.
fn leading_input() -> Result<(), Err> {
    let order = load_input(0, Source::GroupInput).map_err(|_| Err::Encoding)?;
    let first = load_input(0, Source::Input).map_err(|_| Err::Encoding)?;
    if order.as_slice() != first.as_slice() {
        return Err(Err::NotLeading);
    }
    Ok(())
}

/// The pitfall: the payee as the witness of the order's input says.
#[cfg(not(feature = "fixed"))]
fn payee(_data: &[u8]) -> Result<[u8; 32], Err> {
    let witness = ckb_std::high_level::load_witness_args(0, Source::GroupInput).map_err(|_| Err::BadData)?;
    let named = witness.input_type().to_opt().ok_or(Err::BadData)?.raw_data();
    named.as_ref().try_into().map_err(|_| Err::BadData)
}

/// The fix: the payee as the cell's data says.
#[cfg(feature = "fixed")]
fn payee(data: &[u8]) -> Result<[u8; 32], Err> {
    data[..32].try_into().map_err(|_| Err::BadData)
}
