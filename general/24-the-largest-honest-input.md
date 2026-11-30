# 24. The largest honest input

**Class:** a resource limit met by an honest transaction. **Severity:** liveness: the cell
cannot be spent by the transaction it was made for.

## The pattern

A script has a fixed heap. With `ckb-std`'s default allocator it is 516 KB, and an
allocation that does not fit ends the script: the allocator fails, Rust panics, and the
panic handler exits with -1. There is no error to handle and no code of the script's own.

A witness may be large. A transaction may carry several hundred kilobytes, and a batch, a
long proof or a document in a witness gets there honestly. Whether the script survives it
depends on how many copies of that witness it holds at once, and without `std` the easy
code makes one per step:

```rust
let witness = load_witness_args(0, Source::GroupInput)?;   // the witness, owned
let field = witness.lock().to_opt().ok_or(Error::Missing)?; // the field, copied out
let document = field.raw_data().to_vec();                    // and again
```

In `no_std` the molecule types own their bytes, so each accessor that returns an owned
type copies. The allocator rounds sizes up, so the copies cost more than their sum. The
script passes every test, because every test uses a small witness.

Nothing here is an attack. The owner builds the transaction the script was written for and
it is refused. If no other path spends the cell, the CKB in it stays there.

## The transaction

A bond is opened by its owner showing, in the witness, the document its args commit to.
The document is 200 KB. As first written the script exits with -1.

## The fix

Load the witness once and read it where it lies. The `Reader` types borrow:

```rust
let witness = load_witness(0, Source::GroupInput)?;
let reader = WitnessArgsReader::from_slice(&witness)?;
let document: &[u8] = reader.lock().to_opt().ok_or(Error::Missing)?.raw_data();
```

One copy instead of several. The heap is still a limit: decide what the largest honest
input is, test it, and refuse a larger one by name. For data that has no bound, read it in
pieces with the offset argument of the syscall and hash as it goes.

## The question to ask

**What is the largest input an honest user will ever send this script, and has that
transaction been run?** Cycles are the same question with another limit.

## The test

This one runs the other way round from the rest of the catalogue: the honest transaction
is refused as first written and accepted with the fix.

The honest transaction with a document of 200 KB: exit -1 as first written, accepted with
the fix.

Controls: the same transaction with a document of 64 KB passes on both builds, so nothing
but the size is wrong with the large one. A document that is not the one committed to is
refused by name (4) on both builds at 64 KB, and at 200 KB on the fixed build.

Measured in the test: as first written the script passes at 64 KB and exits with -1 at
80 KB; with the fix it passes at 250 KB and exits with -1 at 256 KB. The same vulnerable
source built with a heap of 2 MB passes at 200 KB, which is how the heap was confirmed as
the cause; that build is not part of the suite.

## Runnable

`code/contracts/publish-lock`, test `p24_the_largest_honest_input`.

## Related

- [11](11-queryiter-panics.md): the other exit code that is the library's and not the
  script's.
- [23](23-a-read-cut-short-is-used-anyway.md): the raw read that avoids the heap, and what
  it asks in return.
