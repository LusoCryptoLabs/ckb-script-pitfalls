//! `receipt-vault`: a vault that pays out against receipts. args = `issuer (32)`, the hash of
//! the type script that issues the vault's receipts.
//!
//! A receipt is a cell with `data = issuer (32) · amount (8, little-endian shannons)`. Its
//! holder redeems it by spending it beside the vault: the vault may then shrink by the amounts
//! of the receipts among the inputs, and output 0 is the vault going on, plain, with at least
//! the rest. The receipt's own lock decides who may spend it, so the vault names no payee.
//! A redeemed receipt is gone: no output of the transaction carries the issuer's type. The
//! vault cannot know whether that type lets a receipt move from an input to an output, and a
//! receipt that did would be redeemed again and again.
//!
//! **22, a cell found by its shape.** As first written the vault takes for a receipt any input
//! whose data has the layout and begins with its issuer. Data is written by whoever creates a
//! cell, and no script runs to stop them: a stranger makes a cell with those forty bytes under
//! their own lock, spends it beside the vault, and takes the amount it states. Fixed: a
//! receipt is a cell that carries the issuer's type script, which is what only the issuer
//! could create.
#![no_std]
#![no_main]

use ckb_std::{
    ckb_constants::Source,
    error::SysError,
    high_level::{
        load_cell_capacity, load_cell_data, load_cell_lock_hash, load_cell_type, load_cell_type_hash, load_script,
        load_script_hash,
    },
};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();

#[repr(i8)]
enum Err {
    Encoding = 1,
    BadArgs = 2,
    /// No receipt among the inputs.
    NoReceipt = 3,
    /// Output 0 is not the vault going on with at least what the receipts leave.
    Vault = 4,
    /// An output carries the issuer's type: a receipt goes on after it was redeemed.
    Kept = 5,
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

fn run() -> Result<(), Err> {
    let issuer = load_script().map_err(|_| Err::Encoding)?.args().raw_data();
    if issuer.len() != 32 {
        return Err(Err::BadArgs);
    }
    // One vault per transaction: a second would be opened by the same receipts (entry 01).
    if load_cell_capacity(1, Source::GroupInput).is_ok() {
        return Err(Err::Encoding);
    }
    let held = load_cell_capacity(0, Source::GroupInput).map_err(|_| Err::Encoding)?;

    let mut redeemed: u64 = 0;
    let mut i = 0;
    loop {
        let data = match load_cell_data(i, Source::Input) {
            Ok(d) => d,
            Err(SysError::IndexOutOfBound) => break,
            Err(_) => return Err(Err::Encoding),
        };
        if data.len() == 40 && data[..32] == issuer[..] && issued(i, &issuer)? {
            let amount = u64::from_le_bytes(data[32..].try_into().map_err(|_| Err::Encoding)?);
            redeemed = redeemed.checked_add(amount).ok_or(Err::Encoding)?;
        }
        i += 1;
    }
    if redeemed == 0 {
        return Err(Err::NoReceipt);
    }

    // No receipt among the outputs. Both builds: it is not the pitfall this toy shows.
    let mut k = 0;
    loop {
        match load_cell_type_hash(k, Source::Output) {
            Ok(Some(h)) if h[..] == issuer[..] => return Err(Err::Kept),
            Ok(_) => k += 1,
            Err(SysError::IndexOutOfBound) => break,
            Err(_) => return Err(Err::Encoding),
        }
    }

    let left = held.checked_sub(redeemed).ok_or(Err::Vault)?;
    if load_cell_lock_hash(0, Source::Output).map_err(|_| Err::Vault)? != load_script_hash().map_err(|_| Err::Encoding)?
        || load_cell_type(0, Source::Output).map_err(|_| Err::Vault)?.is_some()
        || !load_cell_data(0, Source::Output).map_err(|_| Err::Vault)?.is_empty()
        || load_cell_capacity(0, Source::Output).map_err(|_| Err::Vault)? < left
    {
        return Err(Err::Vault);
    }
    Ok(())
}

/// The pitfall: the data is all that makes a receipt.
#[cfg(not(feature = "fixed"))]
fn issued(_i: usize, _issuer: &[u8]) -> Result<bool, Err> {
    Ok(true)
}

/// The fix: the cell carries the issuer's type script.
#[cfg(feature = "fixed")]
fn issued(i: usize, issuer: &[u8]) -> Result<bool, Err> {
    let type_hash = load_cell_type_hash(i, Source::Input).map_err(|_| Err::Encoding)?;
    Ok(type_hash.map(|h| h[..] == *issuer).unwrap_or(false))
}
