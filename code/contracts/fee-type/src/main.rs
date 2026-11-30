//! `fee-type`: spending a cell of this type owes a fee.
//!
//! args = `treasury_lock_hash (32) ‖ fee (8, little-endian shannons)`. Creating a cell
//! of this type is free; consuming one requires the outputs to pay `fee` to the
//! treasury. That is the whole contract, and it is enough to exhibit two pitfalls:
//!
//!   * **01, a payment sum is safe only against itself.** As first written, each
//!     instance requires its own `fee` and reads the whole transaction's outputs. Two
//!     cells with different fees are two script groups; both read the same outputs, so
//!     one output covering the larger fee satisfies both. Fixed: every instance sums
//!     the fee of EVERY input carrying this code and owing the same treasury, each at
//!     its own args, and demands that total, which cannot be split. An input carries this
//!     code whether its type names the code by its data hash or by its type hash.
//!   * **02, a typed output meets the capacity.** As first written, any output under the
//!     treasury lock counts, whatever type script it carries; a hostile type meets the
//!     capacity and the treasury cannot spend the cell. Fixed: only pure outputs count,
//!     with no type and no data (a wallet does not count a cell with data as CKB).
//!
//! Build without features for the pitfall, with `--features fixed` for the correction.
#![no_std]
#![no_main]

use ckb_std::{
    ckb_constants::Source,
    ckb_types::packed::Script,
    error::SysError,
    high_level::{load_cell_capacity, load_cell_lock_hash, load_script},
};
#[cfg(feature = "fixed")]
use ckb_std::{
    ckb_types::prelude::Entity,
    high_level::{load_cell_data_hash, load_cell_type, load_cell_type_hash},
};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();

const ARGS_LEN: usize = 40;

#[repr(i8)]
enum Err {
    Encoding = 1,
    BadArgs = 2,
    /// The outputs do not pay what is owed.
    Unpaid = 3,
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

fn run() -> Result<(), Err> {
    let script = load_script().map_err(|_| Err::Encoding)?;
    let args = script.args().raw_data();
    if args.len() != ARGS_LEN {
        return Err(Err::BadArgs);
    }
    let treasury: [u8; 32] = args[..32].try_into().map_err(|_| Err::BadArgs)?;
    let fee = u64::from_le_bytes(args[32..40].try_into().map_err(|_| Err::BadArgs)?);

    // Creation owes nothing: only spending a cell of this type does.
    if !any_group_input()? {
        return Ok(());
    }
    if paid_to(&treasury)? < owed(&script, fee)? {
        return Err(Err::Unpaid);
    }
    Ok(())
}

fn any_group_input() -> Result<bool, Err> {
    match load_cell_capacity(0, Source::GroupInput) {
        Ok(_) => Ok(true),
        Err(SysError::IndexOutOfBound) => Ok(false),
        Err(_) => Err(Err::Encoding),
    }
}

/// What this transaction owes the treasury.
///
/// The pitfall: this instance's fee, and nothing else. Every instance in the transaction
/// reads the same outputs, so with two instances at fees 100 and 50, one output of 100
/// satisfies both: each sees enough for itself and nobody sees the sum.
#[cfg(not(feature = "fixed"))]
fn owed(_script: &Script, fee: u64) -> Result<u64, Err> {
    Ok(fee)
}

/// The fix: sum the fee of EVERY input carrying this code and owing THIS treasury, each at
/// its own args. Every instance for the same treasury walks the same inputs, so they all
/// demand the same indivisible total. Fees owed to another treasury are that treasury's to
/// check: adding them here would make each treasury demand what the others are owed.
#[cfg(feature = "fixed")]
fn owed(script: &Script, _fee: u64) -> Result<u64, Err> {
    let code = code_of(script)?.ok_or(Err::Encoding)?;
    let args = script.args().raw_data();
    let treasury = &args[..32];
    let mut total: u64 = 0;
    let mut i = 0usize;
    loop {
        match load_cell_type(i, Source::Input) {
            Ok(Some(t)) => {
                if code_of(&t)? == Some(code) {
                    let a = t.args().raw_data();
                    if a.len() == ARGS_LEN && &a[..32] == treasury {
                        let f = u64::from_le_bytes(a[32..40].try_into().map_err(|_| Err::BadArgs)?);
                        total = total.saturating_add(f);
                    }
                }
                i += 1;
            }
            Ok(None) => i += 1,
            Err(SysError::IndexOutOfBound) => return Ok(total),
            Err(_) => return Err(Err::Encoding),
        }
    }
}

/// The data hash of the code a script runs, or `None` when its code cell is not among the
/// cell deps. A code cell with a type script is named by the hash of its data or by the hash
/// of that type script: one code, two code hashes, and so two scripts with the same args.
/// Comparing code hash and hash type takes them for two codes. A script that names its code
/// by type is resolved here through the cell deps, where the code cell of every script that
/// runs has to be.
#[cfg(feature = "fixed")]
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

/// What the outputs pay to `lock`.
fn paid_to(lock: &[u8; 32]) -> Result<u64, Err> {
    let mut paid: u64 = 0;
    let mut i = 0usize;
    loop {
        match load_cell_lock_hash(i, Source::Output) {
            Ok(h) => {
                if &h == lock && counts(i)? {
                    let c = load_cell_capacity(i, Source::Output).map_err(|_| Err::Encoding)?;
                    paid = paid.saturating_add(c);
                }
                i += 1;
            }
            Err(SysError::IndexOutOfBound) => return Ok(paid),
            Err(_) => return Err(Err::Encoding),
        }
    }
}

/// Does output `i` count as a payment? The pitfall: yes, whatever type script it carries.
#[cfg(not(feature = "fixed"))]
fn counts(_i: usize) -> Result<bool, Err> {
    Ok(true)
}

/// The fix: only a PURE output counts, with no type and no data. A type the payee does
/// not control meets the capacity while the funds are not theirs to spend, and a wallet
/// does not count a cell with data as CKB.
#[cfg(feature = "fixed")]
fn counts(i: usize) -> Result<bool, Err> {
    if load_cell_type_hash(i, Source::Output).map_err(|_| Err::Encoding)?.is_some() {
        return Ok(false);
    }
    // Read into no room: a cell with any data says how much it has.
    match ckb_std::syscalls::load_cell_data(&mut [], 0, i, Source::Output) {
        Ok(_) => Ok(true),
        Err(SysError::LengthNotEnough(_)) => Ok(false),
        Err(_) => Err(Err::Encoding),
    }
}
