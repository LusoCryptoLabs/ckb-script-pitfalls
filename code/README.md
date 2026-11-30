# Runnable pitfalls

Each general entry in the catalogue has a toy script here that exhibits exactly one
mistake, built twice: as first written (`target/vulnerable/`) and with the correction
(`target/fixed/`, the `fixed` cargo feature). The tests in `tests/tests/pitfalls.rs` run
the same transaction against both and assert what the entry claims: accepted by the one,
refused by the other with the named error code, and the honest transaction of the same
shape accepted by both.

| toy | pitfalls | what it is |
|---|---|---|
| `fee-type` | 01, 02, 13 | a type script whose cells owe a fee to a lock named in the args when spent |
| `payout-lock` | 01, 02 | a lock that releases its cell when exactly one output pays a named recipient an exact amount |
| `owned-type` | 03, 07 | a cell with an owner identity in its data, an always-success lock, and one permissionless action |
| `timed-lock` | 09 | a lock that opens once the input's `since` proves a date has passed |
| `payload-type` | 10 | a cell whose data commits to bytes carried in the witness at the cell's output index |
| `delegate-vault` | 15 | a vault anyone may top up, under a lock that defers to the vault's type |
| `allowance-lock` | 16 | a lock that opens for anyone who pays its owner back what its cells hold, less what each allows |
| `epoch-lock` | 17 | a lock that opens once the input's `since` proves an epoch with a fraction has passed |
| `list-lock` | 18 | a pool paid out to a list of claims by Merkle root, one claim per transaction, in list order |
| `order-type` | 19 | an offer under a lock that opens for anyone, filled by paying its owner the price |
| `cooldown-lock` | 20 | a lock that opens for anyone once the cell has been on chain for a number of blocks |
| `keyed-lock` | 21 | a lock opened by a keyed hash over a message, standing in for a signature |
| `receipt-vault` | 22 | a vault that pays out against the receipt cells spent beside it |
| `frozen-type` | 23 | a record cell whose data may be moved and never changed |
| `publish-lock` | 24 | a bond its owner gets back by showing, in the witness, the document it commits to |

`tests/bin/xudt` is the mainnet xUDT code cell, byte for byte (out point
`0xc07844ce21b38e4b071dd0e1ee3b0e27afd8d7532491327f39b786343f558ab7:0`, data hash
`0x50bd8d6680b8b9cf98b73f3c08faf8b2a21914311954118ad6609be6e78a1b95`). Entry 15 needs real
owner mode, so it runs the real token script; the test checks the hash before using it.

Entry 24 runs the other way round: its subject is an honest transaction that the script as
first written cannot run, so the test asserts exit -1 on the vulnerable build and a pass on
the fixed one, with a smaller transaction of the same shape passing on both.

## Run

Needs the Rust toolchain with the `riscv64imac-unknown-none-elf` target (the
`rust-toolchain.toml` here adds it), `make`, and a C compiler that targets RISC-V for
the small shim `ckb-std` builds: `clang` and `llvm` from your package manager are enough
(the Makefile points `cc` at them when `riscv64-unknown-elf-gcc` is absent). `ckb-testtool`
brings the VM. Proven from zero in `docker run rust:1.85-bookworm` with
`apt-get install make clang llvm`.

```sh
cd code
make test
```

The first run builds every toy twice before any test runs. On a clean CI runner the whole
job takes about a minute and a half; after that the 28 tests run in well under a second. To
see the results without building anything, open the latest
[`make test` run](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/actions/workflows/test.yml)
on `main`.

`make build` alone leaves both builds under `target/`. The tests find them through
`PITFALLS_TARGET` if built elsewhere.

## Reading a test

```rust
let attack = |b| fee_tx(b, &[100, 50], &[Pay { ckb: 100, typed: false }]);
passed(&attack(Vulnerable), "01 vulnerable: one output of 100 answers fees of 100 and 50");
refused(&attack(Fixed), 3, "01 fixed: the total of 150 is demanded");
```

`refused` checks the error **code**, not merely that the transaction failed: a test that
fails for a different reason than the one under test is a test that proves nothing about
it, and that mistake is in the catalogue too (13).

## Adding one

A toy script that does one thing, a `fixed` feature that closes one hole, and a test in
the shape above. If the mistake needs two scripts in one transaction to show, deploy both
in the same `Context`; several of the entries were missed for months because no test
file ever did.
