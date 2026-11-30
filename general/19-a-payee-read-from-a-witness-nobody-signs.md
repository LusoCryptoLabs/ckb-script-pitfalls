# 19. A payee read from a witness nobody signs

**Class:** a term of the deal taken from bytes no party committed to. **Severity:** High:
whoever builds the transaction chooses the term.

## The pattern

A witness is the convenient place to pass a script its parameters: which action this is,
who gets paid, at what index something sits. The script reads the field and acts on it.

```rust
let witness = load_witness_args(0, Source::GroupInput)?;
let payee = witness.input_type().to_opt().ok_or(Error::BadData)?.raw_data();
// ... require an output paying `payee` the price
```

A witness is not part of the transaction hash. It is covered only by a lock that hashes it
into what it signs, and the usual lock covers the witnesses of its own inputs, not those of
another group. So for every field a script reads from a witness, somebody has to have
signed it, or it says whatever the last person to touch the transaction wanted.

Two cases:

- The cell sits under a lock that opens for anyone (an order, a pool, any shared cell).
  Nobody signs anything for that input. Its witness is written by whoever builds the
  transaction.
- The cell's owner signs, but the field is in a witness their lock does not cover, or the
  lock signs the transaction hash alone. The transaction can be passed on with that field
  rewritten and every signature still valid.

A payee is the plainest case. An action is the same: if "cancel" and "fill" are told apart
by a witness byte nobody signed, anyone picks the cheaper one.

## The transaction

An order cell holds what is for sale and states the owner and the price in its data. The
type script reads the owner to pay from the witness of the order's input. A filler writes
their own lock hash there, adds an output paying themselves the price, and takes what the
cell holds for nothing.

## The fix

The payee comes from the cell, which only its creator wrote:

```rust
let owner: [u8; 32] = data[..32].try_into()?;
```

A term belongs in the cell's data or in its args. What a witness may carry is what cannot
hurt if it is changed (a hint the script then checks against the cell, a proof that is
either valid or not) and what a signature covers by a rule the script itself enforces.

## The question to ask

**For each field the script reads from a witness: who signed it, and with which lock?** If
the answer is "the application fills it in", it is the attacker's field.

## The test

Alice's order: a cell of 1,000 CKB for 300 CKB. Mallory fills it, names herself in the
witness and pays herself 300 CKB: accepted as first written, refused with the fix (3,
unpaid).

Controls on both builds: the fill that names Alice and pays Alice passes, and a fill that
names Alice and pays Mallory is refused (3), so the payment is checked either way and the
only difference is where the name comes from.

The toy's wallets are locks that open for anyone, as everywhere in `code/`, so the test
shows the first case above: the filler writes the field. It does not show a field rewritten
under a real signature.

Outside the class, on both builds: the order must be the transaction's first input, so one
payment answers one order (entry 01). Two orders of Alice at 300 CKB each, one naming the
order code by its type hash and one by its data hash, filled with a single payment of 300
CKB, are refused (5); each alone is filled for 300 CKB. Test
`order_type_one_payment_answers_one_order`.

## Runnable

`code/contracts/order-type`, test `p19_a_payee_read_from_a_witness_nobody_signs`.

## Related

- [10](10-witnesses-by-output-index.md): where a witness is found; this entry is about who
  wrote it.
- [02](02-a-typed-output-meets-the-capacity.md): what counts as paid; the toy counts plain
  outputs only.
