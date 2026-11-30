//! `allowance-lock`: a cell that anyone may spend, as long as its owner gets back what it holds,
//! less an allowance the cell names (the fee a relayer may keep for the work).
//!
//! args = `owner lock hash (32) · allowance (8, little-endian shannons)`. Cells of one owner are
//! counted together across the whole transaction, as entry 01 asks: what all of the owner's
//! cells hold, less what all of them allow, must reach the owner's plain outputs. A cell is
//! one of them when its lock runs this code, whether it names the code by its data hash or by
//! its type hash.
//!
//! **16, an allowance anyone can claim.** The allowances are summed as each cell states them,
//! and anyone may make a cell under this lock naming any owner. So a stranger makes one for
//! the victim that allows more than it holds, spends it beside the victim's real cell, and the
//! sum of allowances covers both: the victim's CKB goes where the stranger likes. Fixed: a
//! cell's allowance counts up to the CKB that cell holds, so one made by anyone adds nothing
//! the owner could lose.
#![no_std]
#![no_main]

use ckb_std::{
    ckb_constants::Source,
    ckb_types::{packed::Script, prelude::*},
    error::SysError,
    high_level::{
        load_cell_capacity, load_cell_data_hash, load_cell_lock, load_cell_lock_hash, load_cell_type,
        load_cell_type_hash, load_script,
    },
};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();

#[repr(i8)]
enum Err {
    Encoding = 1,
    /// The owner's plain outputs and the allowances do not reach what the owner's cells held.
    Underpaid = 2,
}

impl From<SysError> for Err {
    fn from(_: SysError) -> Self {
        Err::Encoding
    }
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

fn terms(args: &[u8]) -> Option<([u8; 32], u64)> {
    if args.len() != 40 {
        return None;
    }
    Some((args[..32].try_into().ok()?, u64::from_le_bytes(args[32..].try_into().ok()?)))
}

fn run() -> Result<(), Err> {
    let me = load_script()?;
    let (owner, _) = terms(&me.args().raw_data()).ok_or(Err::Encoding)?;
    let code = code_of(&me)?.ok_or(Err::Encoding)?;

    // Every input under this lock code for this owner, whatever its allowance and however
    // its lock names the code.
    let mut held: u128 = 0;
    let mut allowed: u128 = 0;
    let mut i = 0;
    loop {
        let lock = match load_cell_lock(i, Source::Input) {
            Ok(l) => l,
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        };
        if code_of(&lock)? == Some(code) {
            if let Some((o, allowance)) = terms(&lock.args().raw_data()) {
                if o == owner {
                    let capacity = load_cell_capacity(i, Source::Input)?;
                    held += u128::from(capacity);
                    allowed += u128::from(allowance_of(allowance, capacity));
                }
            }
        }
        i += 1;
    }

    // What the owner gets: plain cells under their lock, with no type and no data (entry 02;
    // a wallet does not count a cell with data as CKB).
    let mut paid: u128 = 0;
    let mut k = 0;
    loop {
        let lock = match load_cell_lock_hash(k, Source::Output) {
            Ok(l) => l,
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e.into()),
        };
        if lock == owner && load_cell_type(k, Source::Output)?.is_none() && no_data(k)? {
            paid += u128::from(load_cell_capacity(k, Source::Output)?);
        }
        k += 1;
    }
    if paid + allowed < held {
        return Err(Err::Underpaid);
    }
    Ok(())
}

/// The data hash of the code a script runs, or `None` when its code cell is not among the
/// cell deps. A code cell with a type script is named by the hash of its data or by the hash
/// of that type script: one code, two code hashes, and so two scripts with the same args.
/// Comparing code hash and hash type takes them for two codes. A script that names its code
/// by type is resolved here through the cell deps, where the code cell of every script that
/// runs has to be.
fn code_of(script: &Script) -> Result<Option<[u8; 32]>, Err> {
    let named: [u8; 32] = script.code_hash().as_slice().try_into().map_err(|_| Err::Encoding)?;
    // Hash type 1 names the code cell by its type script; every other names its data.
    if script.hash_type().as_slice() != [1] {
        return Ok(Some(named));
    }
    let mut i = 0;
    loop {
        match load_cell_type_hash(i, Source::CellDep) {
            Ok(Some(h)) if h == named => {
                return Ok(Some(load_cell_data_hash(i, Source::CellDep).map_err(|_| Err::Encoding)?))
            }
            Ok(_) => i += 1,
            Err(SysError::IndexOutOfBound) => return Ok(None),
            Err(_) => return Err(Err::Encoding),
        }
    }
}

/// Whether output `k` holds no data: read into no room, a cell with any says how much it has.
fn no_data(k: usize) -> Result<bool, Err> {
    match ckb_std::syscalls::load_cell_data(&mut [], 0, k, Source::Output) {
        Ok(_) => Ok(true),
        Err(SysError::LengthNotEnough(_)) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// The pitfall: an allowance counts as the cell states it.
#[cfg(not(feature = "fixed"))]
fn allowance_of(allowance: u64, _capacity: u64) -> u64 {
    allowance
}

/// The fix: never more than the cell itself holds.
#[cfg(feature = "fixed")]
fn allowance_of(allowance: u64, capacity: u64) -> u64 {
    allowance.min(capacity)
}
