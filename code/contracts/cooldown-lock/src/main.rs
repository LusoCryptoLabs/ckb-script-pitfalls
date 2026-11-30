//! `cooldown-lock`: a cell that opens, for anyone, once it has been on chain long enough.
//! args = `delay (8, little-endian blocks)`.
//!
//! A relative `since` on an input makes consensus hold the transaction back until that input's
//! cell is that old. It says nothing about any other input.
//!
//! **20, a relative `since` read from another input.** As first written the lock asks whether
//! some input of the transaction carries a relative block `since` of at least the delay. An
//! old cell of anyone's, spent beside a cell created under this lock a block ago, answers for
//! it, and the new cell opens at once. Fixed: every input of this lock's group carries the
//! `since` itself.
#![no_std]
#![no_main]

use ckb_std::{
    ckb_constants::Source,
    error::SysError,
    high_level::{load_input_since, load_script},
    since::{LockValue, Since},
};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();

#[repr(i8)]
enum Err {
    Encoding = 1,
    BadArgs = 2,
    /// The delay is not proven for this lock's cells.
    TooYoung = 3,
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

/// A relative `since`, counted in blocks, of at least `delay` (the flags are entry 09).
fn old_enough(since: u64, delay: u64) -> bool {
    let since = Since::new(since);
    since.is_relative() && matches!(since.extract_lock_value(), Some(LockValue::BlockNumber(n)) if n >= delay)
}

fn run() -> Result<(), Err> {
    let args = load_script().map_err(|_| Err::Encoding)?.args().raw_data();
    let delay = u64::from_le_bytes(args.as_ref().try_into().map_err(|_| Err::BadArgs)?);
    check(delay)
}

/// The pitfall: some input of the transaction, whichever.
#[cfg(not(feature = "fixed"))]
fn check(delay: u64) -> Result<(), Err> {
    let mut i = 0;
    loop {
        match load_input_since(i, Source::Input) {
            Ok(s) if old_enough(s, delay) => return Ok(()),
            Ok(_) => i += 1,
            Err(SysError::IndexOutOfBound) => return Err(Err::TooYoung),
            Err(_) => return Err(Err::Encoding),
        }
    }
}

/// The fix: each input of this group.
#[cfg(feature = "fixed")]
fn check(delay: u64) -> Result<(), Err> {
    let mut i = 0;
    loop {
        match load_input_since(i, Source::GroupInput) {
            Ok(s) if old_enough(s, delay) => i += 1,
            Ok(_) => return Err(Err::TooYoung),
            Err(SysError::IndexOutOfBound) => return Ok(()),
            Err(_) => return Err(Err::Encoding),
        }
    }
}
