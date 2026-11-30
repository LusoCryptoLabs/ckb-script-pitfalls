# NN. The class in a few words

**Class:** one line that names it. **Severity:** High, Medium or Low, and what is at stake.

## The pattern

What the script does, and why it looks right. A few lines of code.

```rust
// the lines that carry the mistake
```

## The transaction

The transaction that exploits it, in words: which cells go in, which come out, who gains
and who loses.

## The fix

The smallest change that closes the class, with the code.

```rust
// the lines that carry the fix
```

## The question to ask

**The one question a reviewer asks of any script to find this class.**

## The test

What the test builds, what the build as written does with it, and what the fixed build
does, with the error code. Then the controls: the honest transaction on both builds.

## Runnable

`code/contracts/<toy>`, test `pNN_<short_name>`.

## Related

- [NN](NN-other-entry.md): how it relates.

## Credit

Who found it, with a link to the public issue, audit or pull request. Leave this section
out when there is nobody to credit.
