# 18. A verifier's answer is not read

**Class:** a proof check whose result is dropped. **Severity:** High: whatever the proof
guards is open to any proof that parses.

## The pattern

A proof check has three outcomes, and many are written with two channels for them: an
error for a proof that cannot be parsed, and a boolean for one that can.

```rust
/// Err: the proof is malformed. Ok(true): it leads to the root. Ok(false): it does not.
fn verify(root: &[u8], leaf: [u8; 32], proof: &[u8]) -> Result<bool, Error>
```

The caller writes the line every other call in the script has:

```rust
verify(&root, leaf, proof)?;
```

`?` handles the error and the boolean is thrown away. The compiler says nothing: a `bool`
may be ignored. From then on a false proof and a true one are the same to the script, as
long as the false one is well formed.

Tests rarely catch it. The usual negative test hands the script garbage (a proof of the
wrong length, a flipped byte in a length field), the parser refuses it, and the test goes
green with the right kind of failure for the wrong reason.

## The transaction

A pool pays a list of claims, committed to by a Merkle root: each leaf is a place in the
list, an owner and an amount. A stranger who is not on the list builds a claim naming
themselves and any amount up to what the pool holds, and attaches a proof copied from
somebody else's claim. The proof parses, the walk ends at a hash that is not the root,
`verify` answers `Ok(false)`, and the script pays.

## The fix

Read the answer:

```rust
if !verify(&root, leaf, proof)? {
    return Err(Error::NotListed);
}
```

Better, do not write the second channel at all: a verifier that returns `Result<(), Error>`
with an error for "false" cannot be half listened to. Where the verifier is a library's,
wrap it once in a function that does, and call only the wrapper.

## The question to ask

**For every check in the script: what does it return when the input is well formed and
wrong, and who reads that?** A boolean, a count of valid signatures, an `Option` that is
`None`, a status code from a spawned or executed script. Each of them needs a test whose
input parses and is false.

## The test

A pool of 1,000 CKB for two claims, Alice 100 CKB and Bob 200 CKB. Mallory claims 900 CKB
with Alice's proof: accepted as first written, refused with the fix (3, not listed).

Controls on both builds: Alice's claim with the same proof passes, and Mallory's claim with
a proof that does not parse is refused (2), which shows the vulnerable build does run the
check and listens to its error alone. On the fixed build, Alice claiming 101 CKB is refused
(3).

## Runnable

`code/contracts/list-lock`, test `p18_a_verifiers_answer_is_not_read`.

## Related

- [13](13-examples-are-not-properties.md): the negative example that fails for another
  reason than the one it was written for.
- [11](11-queryiter-panics.md): the other way a library's answer is not the script's.
