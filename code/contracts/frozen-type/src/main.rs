//! `frozen-type`: a record that never changes. The cell's data is a record of up to 128
//! bytes (the terms of an agreement, a published statement). Whoever holds the cell may move
//! it or destroy it; nobody may change a byte of it.
//!
//! The script reads the record with the raw syscall into a buffer of 128 bytes, once for the
//! input and once for the output, and compares the two.
//!
//! **23, a read cut short is used anyway.** When the data is longer than the buffer the
//! syscall fills the buffer with the first bytes and returns `LengthNotEnough` with the real
//! length. As first written the script takes that for a read that worked: the buffer is full,
//! after all. A record of 160 bytes is then compared over its first 128, and the rest can be
//! rewritten by whoever holds the cell. Fixed: a read that did not fit is refused, on
//! creation too, so no record longer than the buffer exists.
#![no_std]
#![no_main]

use ckb_std::{ckb_constants::Source, error::SysError, high_level::load_cell_capacity, syscalls};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();

/// The longest record.
const MAX: usize = 128;

#[repr(i8)]
#[allow(dead_code)]
enum Err {
    Encoding = 1,
    /// The record in the output is not the record in the input.
    Changed = 2,
    /// The record does not fit the buffer, so it was not read whole. Fixed build only.
    TooLong = 3,
    /// More than one record of this type on a side.
    Arity = 4,
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

/// The record on one side of the transaction: its bytes and how many there are, or `None`
/// when that side has no record.
fn record(source: Source) -> Result<Option<([u8; MAX], usize)>, Err> {
    let mut buf = [0u8; MAX];
    match syscalls::load_cell_data(&mut buf, 0, 0, source) {
        Ok(len) => Ok(Some((buf, len))),
        Err(SysError::IndexOutOfBound) => Ok(None),
        Err(SysError::LengthNotEnough(_)) => cut_short(buf),
        Err(_) => Err(Err::Encoding),
    }
}

/// The pitfall: the buffer came back full, so the read is taken as done.
#[cfg(not(feature = "fixed"))]
fn cut_short(buf: [u8; MAX]) -> Result<Option<([u8; MAX], usize)>, Err> {
    Ok(Some((buf, MAX)))
}

/// The fix: a read that did not fit is not a read.
#[cfg(feature = "fixed")]
fn cut_short(_buf: [u8; MAX]) -> Result<Option<([u8; MAX], usize)>, Err> {
    Err(Err::TooLong)
}

fn run() -> Result<(), Err> {
    if load_cell_capacity(1, Source::GroupInput).is_ok() || load_cell_capacity(1, Source::GroupOutput).is_ok() {
        return Err(Err::Arity);
    }
    let before = record(Source::GroupInput)?;
    let after = record(Source::GroupOutput)?;
    // Created (nothing before) or destroyed (nothing after): there is nothing to compare.
    if let (Some((old, old_len)), Some((new, new_len))) = (before, after) {
        if old_len != new_len || old[..old_len] != new[..new_len] {
            return Err(Err::Changed);
        }
    }
    Ok(())
}
