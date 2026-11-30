# 20. A relative `since` read from another input

**Class:** a time proof taken from the wrong input. **Severity:** a delay that anyone can
skip.

## The pattern

A relative `since` on an input is a promise consensus keeps for that input: the transaction
is not accepted until the cell that input spends is that old. It is the usual way a lock
learns the age of its own cell, and it speaks for one cell.

A lock that wants "this cell has been on chain for N blocks" must therefore read the
`since` of its own input. Two shapes read another:

```rust
// some input carries it
for i in 0.. {
    if old_enough(load_input_since(i, Source::Input)?) { return Ok(()) }
}

// the first input carries it
if !old_enough(load_input_since(0, Source::Input)?) { return Err(TooYoung) }
```

Both hold in every test with one input. With two, the `since` that satisfies the script
belongs to a cell that has nothing to do with it. `Source::GroupInput` at index 0 has the
same fault in a smaller form: the lock runs once for all the cells under it, so the first
cell of the group answers for the others.

## The transaction

A cell is created under the delay lock. In the next transaction it is spent with no
`since` at all, beside any old cell of the spender's own, whose input carries a relative
`since` of N blocks. Consensus checks that the old cell is old, which it is. The script
finds the `since` it was looking for. The delay never ran.

Where the delay is a dispute window, a withdrawal notice or a cooling off period, this is
the whole protection.

## The fix

Every input of the group carries the `since`:

```rust
for i in 0.. {
    match load_input_since(i, Source::GroupInput) {
        Ok(s) if old_enough(s) => {}
        Ok(_) => return Err(TooYoung),
        Err(SysError::IndexOutOfBound) => break,
        Err(e) => return Err(e.into()),
    }
}
```

A type script that enforces a delay has the same duty over the inputs that carry it.

## The question to ask

**Whose age does this `since` prove, and is that the cell the rule is about?** Then: with
two cells under this script in one transaction, is the rule checked for each?

## The test

A cell under a lock with a delay of 100 blocks, spent with no `since` beside a cell of
Mallory's whose input carries a relative `since` of 100 blocks: accepted as first written,
refused with the fix (3, too young).

Controls on both builds: the cell's own input with a `since` of 100 blocks passes, alone
and beside a second plain input; 99 blocks is refused (3); no `since` anywhere is refused
(3); another input with 99 blocks is refused (3), so the vulnerable build does compare the
value it finds.

The test harness runs scripts and does not apply the `since` rule itself, as in entries 09
and 17. What the test shows is what the script accepts.

## Runnable

`code/contracts/cooldown-lock`, test `p20_a_relative_since_read_from_another_input`.

## Related

- [09](09-since-flags.md): reading the flags of a `since` before its value.
- [01](01-a-payment-sum-is-safe-only-against-itself.md): the same blind spot for payments,
  one fact in the transaction answering for several cells.
