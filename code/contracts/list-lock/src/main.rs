//! `list-lock`: a pool of CKB paid out to a list of claims, one claim per transaction.
//!
//! args = the list's Merkle root. Leaf `i` is the hash of `i (8, little-endian) · owner lock
//! hash (32) · amount (8, little-endian shannons)`. The pool's data is the index of the next
//! claim, so the claims are paid in list order and each is paid once. A claim spends the pool
//! with, in the witness lock field, `owner (32) · amount (8)` and then the proof, one step per
//! level: `side (1) · sibling (32)`, side 0 when the sibling is on the right, 1 on the left.
//! Output 0 is the pool going on (same lock, no type, the next index, at least what it held
//! less the amount) and output 1 pays the owner the amount in a plain cell.
//!
//! **18, a verifier's answer is not read.** The proof check returns an error for a proof it
//! cannot parse and a boolean for one it can: `Ok(true)` when the path ends at the root,
//! `Ok(false)` when it does not. As first written the script calls it with `?` and goes on,
//! so only the error stops a claim. Any well formed proof passes, true or false, and a
//! stranger claims any amount for themselves. Fixed: the answer is read, and `false` is
//! refused.
#![no_std]
#![no_main]

use blake2b_ref::Blake2bBuilder;
use ckb_std::{
    ckb_constants::Source,
    high_level::{
        load_cell_capacity, load_cell_data, load_cell_lock_hash, load_cell_type, load_script, load_script_hash,
        load_witness_args,
    },
};

ckb_std::entry!(program_entry);
ckb_std::default_alloc!();

const LEAF: &[u8] = b"pitfall-18-leaf";
const PAIR: &[u8] = b"pitfall-18-pair";

#[repr(i8)]
#[allow(dead_code)]
enum Err {
    Encoding = 1,
    /// The proof cannot be parsed: a step cut short, or a side that is neither 0 nor 1.
    BadProof = 2,
    /// The proof is well formed and does not end at the root. Fixed build only.
    NotListed = 3,
    /// Output 0 is not the pool going on with the next index and what is left.
    Pool = 4,
    /// Output 1 does not pay the owner the amount in a plain cell.
    Unpaid = 5,
}

pub fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => e as i8,
    }
}

fn hash(personal: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2bBuilder::new(32).personal(personal).build();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// Whether `proof` leads from `leaf` to `root`. An error only when the proof cannot be
/// parsed; a proof that parses and is false is `Ok(false)`.
fn verify(root: &[u8], leaf: [u8; 32], proof: &[u8]) -> Result<bool, Err> {
    let mut h = leaf;
    for step in proof.chunks(33) {
        if step.len() != 33 {
            return Err(Err::BadProof);
        }
        h = match step[0] {
            0 => hash(PAIR, &[&h, &step[1..]]),
            1 => hash(PAIR, &[&step[1..], &h]),
            _ => return Err(Err::BadProof),
        };
    }
    Ok(h[..] == *root)
}

/// The pitfall: the error is propagated and the answer is dropped.
#[cfg(not(feature = "fixed"))]
fn listed(root: &[u8], leaf: [u8; 32], proof: &[u8]) -> Result<(), Err> {
    verify(root, leaf, proof)?;
    Ok(())
}

/// The fix: the answer is read.
#[cfg(feature = "fixed")]
fn listed(root: &[u8], leaf: [u8; 32], proof: &[u8]) -> Result<(), Err> {
    if !verify(root, leaf, proof)? {
        return Err(Err::NotListed);
    }
    Ok(())
}

fn run() -> Result<(), Err> {
    let root = load_script().map_err(|_| Err::Encoding)?.args().raw_data();
    if root.len() != 32 {
        return Err(Err::Encoding);
    }
    // One pool per transaction: a second cell of this lock would share the one claim.
    if load_cell_capacity(1, Source::GroupInput).is_ok() {
        return Err(Err::Encoding);
    }
    let held = load_cell_capacity(0, Source::GroupInput).map_err(|_| Err::Encoding)?;
    let index: [u8; 8] = load_cell_data(0, Source::GroupInput)
        .map_err(|_| Err::Encoding)?
        .as_slice()
        .try_into()
        .map_err(|_| Err::Encoding)?;

    let witness = load_witness_args(0, Source::GroupInput).map_err(|_| Err::Encoding)?;
    let claim = witness.lock().to_opt().ok_or(Err::Encoding)?.raw_data();
    if claim.len() < 40 {
        return Err(Err::Encoding);
    }
    let (owner, amount_bytes, proof) = (&claim[..32], &claim[32..40], &claim[40..]);
    let amount = u64::from_le_bytes(amount_bytes.try_into().map_err(|_| Err::Encoding)?);

    listed(&root, hash(LEAF, &[&index, owner, amount_bytes]), proof)?;

    // Output 0: the pool going on, with the next index and at least what is left.
    let next = u64::from_le_bytes(index).checked_add(1).ok_or(Err::Encoding)?;
    let left = held.checked_sub(amount).ok_or(Err::Pool)?;
    if load_cell_lock_hash(0, Source::Output).map_err(|_| Err::Pool)? != load_script_hash().map_err(|_| Err::Encoding)?
        || load_cell_type(0, Source::Output).map_err(|_| Err::Pool)?.is_some()
        || load_cell_data(0, Source::Output).map_err(|_| Err::Pool)?[..] != next.to_le_bytes()
        || load_cell_capacity(0, Source::Output).map_err(|_| Err::Pool)? < left
    {
        return Err(Err::Pool);
    }
    // Output 1: the owner paid, in a cell with no type and no data (entry 02).
    if load_cell_lock_hash(1, Source::Output).map_err(|_| Err::Unpaid)?[..] != *owner
        || load_cell_type(1, Source::Output).map_err(|_| Err::Unpaid)?.is_some()
        || !load_cell_data(1, Source::Output).map_err(|_| Err::Unpaid)?.is_empty()
        || load_cell_capacity(1, Source::Output).map_err(|_| Err::Unpaid)? < amount
    {
        return Err(Err::Unpaid);
    }
    Ok(())
}
