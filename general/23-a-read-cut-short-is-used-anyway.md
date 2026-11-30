# 23. A read cut short is used anyway

**Class:** a partial read taken for a whole one. **Severity:** the part that was not read
is not checked.

## The facts

The loading syscalls (cell data, a witness, a script, a cell field) take a buffer and an
offset. When the data from that offset does not fit the buffer, the syscall copies what
fits and reports how many bytes there are from that offset. `ckb-std` returns that as an
error that carries the length:

```rust
match syscalls::load_cell_data(&mut buf, 0, index, source) {
    Ok(len) => { /* the whole data, len bytes */ }
    Err(SysError::LengthNotEnough(full)) => { /* buf is full; the data is `full` bytes */ }
    Err(e) => return Err(e.into()),
}
```

`LengthNotEnough` is an error that arrives with the buffer filled. This is by design: it is
how a script reads a prefix, or asks for a length with an empty buffer.

## Where it goes wrong

A script with a fixed buffer, written for data that always fits, meets the error on the
first oversized input and somebody makes it go away:

```rust
Err(SysError::LengthNotEnough(_)) => Ok((buf, buf.len())),   // "the buffer is full, fine"
```

or the result is never matched at all (`let _ = load(..)`, `.ok()`, `unwrap_or(buf.len())`).
From then on the script works on a prefix and believes it has the whole:

- a compare of two cells' data compares their first bytes;
- a hash of the data is a hash of its first bytes;
- "the data is exactly this record" is true of anything that starts with the record;
- a list read from a witness stops where the buffer does.

## The transaction

A type script keeps a record unchanged: it reads the data of its input and of its output
into 128 bytes each and compares. A record of 160 bytes is created. Its holder spends it
into a cell whose data differs after byte 128. Both reads come back cut short, both
buffers are equal, and the record that could never change has changed.

## The fix

A read that did not fit is refused, or read again at the length the error gave:

```rust
Err(SysError::LengthNotEnough(_)) => return Err(Error::TooLong),
```

The refusal must also run when the cell is created, so that no cell exists whose data the
script cannot read whole. The high level `load_cell_data` of `ckb-std` reads again into a
vector of the right size, which is correct and costs heap (entry 24).

## The question to ask

**For every raw load: what happens when the data is one byte longer than the buffer?**

## The test

A record of 160 bytes whose byte 150 is rewritten in the output: accepted as first written,
refused with the fix (3, too long).

Controls on both builds: a record of 128 bytes, the longest that fits, moves unchanged; the
same record with its first byte or its last byte changed is refused (2, changed). On the
vulnerable build the long record with byte 100 or byte 127 changed is refused (2) and with
byte 128 changed is accepted: the compare works over what was read, and the line between
checked and unchecked is the end of the buffer.

On creation: a record of 160 bytes is created as first written and refused with the fix
(3); a record of 128 bytes is created on both builds.

## Runnable

`code/contracts/frozen-type`, test `p23_a_read_cut_short_is_used_anyway`.

## Related

- [03](03-a-truncated-compare-fails-open.md): a compare over the wrong number of bytes,
  from the other direction.
- [02](02-a-typed-output-meets-the-capacity.md): the correct use of the same syscall, a
  read into no room to ask whether a cell has data.
