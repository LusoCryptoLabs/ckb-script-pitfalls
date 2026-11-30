# 22. A cell found by its shape

**Class:** a cell taken for the product's own because it looks like one. **Severity:**
High where the cell stands for a claim: anyone writes themselves a claim.

## The pattern

A product has cells that mean something: a receipt for a deposit, an order, a ticket. A
script, or the application's indexer, has to find them among the cells of a transaction or
of the chain, and the first way to hand is the layout:

```rust
// a receipt: 32 bytes of issuer, 8 bytes of amount
if data.len() == 40 && data[..32] == issuer { redeemed += amount(&data) }
```

Nothing runs when a cell is created except the type script on that cell, if it has one.
Data is free: anyone may create a cell with any bytes in it, under any lock. So is a lock:
a cell "under the order lock" naming anyone as its maker costs its capacity and nothing
else. A cell is the product's own only when a script that the product controls ran at its
creation, and that is its type script.

The same holds off chain. An indexer that lists every cell with the order lock and a
plausible layout lists the stranger's cells too, with whatever price, maker and hidden
extras (a type script attached, a field out of range) the stranger chose.

## The transaction

A vault pays out against receipts spent beside it. A stranger creates a cell under their
own lock with forty bytes of data: the issuer the vault expects and the amount they want.
They spend it with the vault. The vault finds a receipt by its layout, lets the amount go,
and the stranger takes it.

## The fix

A receipt is a cell that carries the issuer's type script:

```rust
if load_cell_type_hash(i, Source::Input)? != Some(issuer) { continue }
```

and that type script lets a receipt be created only by the rule that makes it a receipt (a
deposit made in the same transaction, the issuer's authorization). Then the data can be
trusted, because the type checked it when the cell was made.

A receipt that pays out must also be gone afterwards. The vault cannot know whether the
issuer's type lets a receipt go from an input to an output, as a type that lets receipts
change hands does, and a receipt that did would be redeemed again. So the toy's vault, in
both builds, refuses a transaction with the issuer's type among its outputs.

For an application: filter by the type script, then validate every field anyway, and treat
a cell that fails as not there.

## The question to ask

**What script ran when this cell was created, and could a stranger have created one that
this code would take for it?** For every cell the script reads that is not its own group,
and for every cell the application lists.

## The test

A vault of 1,000 CKB. Mallory spends beside it a cell with no type whose data is a receipt
for 900 CKB, and takes 900 CKB: accepted as first written, refused with the fix (3, no
receipt).

Controls on both builds: a receipt that carries the issuer's type is redeemed for the same
900 CKB, and a cell with no data opens nothing (3), so the vulnerable build does ask for a
receipt and takes the imitation for one.

Outside the class, on both builds: an issued receipt redeemed and left among the outputs,
under the same type and with the same data, is refused (5), and the same redemption without
it passes. Test `receipt_vault_a_redeemed_receipt_is_gone`.

In the test the issuer's type is a script that always succeeds, with args of its own. The
vault needs only its hash; how receipts are issued is outside the toy.

## Runnable

`code/contracts/receipt-vault`, test `p22_a_cell_found_by_its_shape`.

## Related

- [16](16-an-allowance-anyone-can-claim.md): terms stated by a cell anyone can make, under
  a lock; here the cell is taken for another kind of cell altogether.
- [15](15-a-lock-anyone-can-open-is-an-owner-key.md): what a lock proves and what it does
  not.
