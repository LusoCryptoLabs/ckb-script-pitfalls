# 21. A signed message that works twice

**Class:** a signature over a message that does not say what it is for. **Severity:** High:
one authorization spends more than one thing.

## The pattern

The usual lock signs the transaction hash, and a transaction hash names every input by out
point. An out point exists once, so that signature works once.

A script that builds its own message loses this unless it puts it back. The reasons to
build one are good ones: an authorization made before the transaction exists, an intent
somebody else completes, a message a wallet can show to its user.

```rust
// "pay these outputs"
for (output, data) in outputs {
    message.update(output.as_slice());
    message.update(&(data.len() as u64).to_le_bytes());
    message.update(data);
}
```

That message says where the money goes. It does not say:

- **which cell pays.** Any other cell under the same key accepts the same signature with
  the same outputs.
- **which script.** The same key under another script, or another version of this one,
  that builds its message the same way accepts it too.
- **which chain.** The same key holding cells on another network.

A signature is public from the moment it is broadcast. Anyone may copy it.

## The transaction

Alice holds two cells of 1,000 CKB under the lock. She authorizes a payment of 1,000 CKB
to Bob and spends the first cell. The witness is on chain. Somebody builds a second
transaction: Alice's other cell as the input, the same output to Bob, the same witness.
The message is identical, so the authorization holds, and Alice has paid twice.

Where part of the outputs is left out of the message (a fee, a change output), the copy
pays whoever builds it instead.

## The fix

The message names the cell it spends:

```rust
message.update(load_input(0, Source::GroupInput)?.previous_output().as_slice());
```

and, when the authorization has to exist before the cell does, something else that exists
once: a nonce the script records as used in a cell, or the script's own hash together with
a counter kept in the cell's data. The script hash in the message keeps it from another
script; a network identifier keeps it from another chain.

## The question to ask

**Take a valid witness from one transaction. In what other transaction is it valid?**
Another cell of the same owner, the same cell's successor, another script under the same
key, another network. Each one the message does not rule out is a second use.

## The test

Two cells of Alice under the lock. One authorization, for the first cell, of a payment of
1,000 CKB to Bob. The same witness spending the second cell to Bob: accepted as first
written, refused with the fix (3, unauthorized).

Controls on both builds: the authorized payment from the authorized cell passes, for
either cell; the same witness with the output paying Mallory is refused (3), so the
message is checked on both builds and the only gap is the cell.

The toy does not verify a signature. A keyed hash stands in for one, with the key in the
lock's args, so the lock protects nothing by itself. What the message covers is the
subject, and it is the same question whatever checks the message.

Outside the class, on both builds: the cell must be the transaction's first input. Two
authorizations of the same payment of 1,000 CKB to Bob, each for its own cell, put in one
transaction that pays Bob once, are refused (5), for two keys and for one key whose two
cells name the lock's code by its type hash and by its data hash (entry 01). Test
`keyed_lock_two_authorizations_one_payment`.

## Runnable

`code/contracts/keyed-lock`, test `p21_a_signed_message_that_works_twice`.

## Related

- [19](19-a-payee-read-from-a-witness-nobody-signs.md): the other side, a term that no
  signature covers at all.
