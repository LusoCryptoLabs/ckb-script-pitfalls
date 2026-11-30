# Contributing

This catalogue belongs to whoever writes CKB scripts. Three kinds of contribution are
welcome, in this order of value.

## 1. Break a fixed toy

Every toy in [`code/`](code/README.md) is built twice: as first written, and fixed. The
fixed build is a claim that the class is closed in that toy. If you can build a transaction
the fixed build accepts and should not, that is the best contribution there is: it means
the entry teaches a fix that does not hold.

Open an issue with the transaction, or a pull request with a test that fails on the fixed
build. It has happened before, see [Credits](README.md#credits).

A fix that changes what a fixed toy accepts also updates its row in the table under
[Break the fixed toys](README.md#break-the-fixed-toys): the new date, and who broke it.

## 2. Add a class

An entry needs three things:

1. **The pattern**: what the script does, in a few lines of code.
2. **The transaction** that exploits it.
3. **The test** that catches it, with its control.

Copy [`TEMPLATE.md`](TEMPLATE.md) to `general/NN-a-short-name.md` with the next free
number. Add a toy script under `code/contracts/`, built as written and with the `fixed`
cargo feature, and a test `pNN_a_short_name` in `code/tests/tests/pitfalls.rs`. Add the
entry to the table in `README.md` and the toy to the table in `code/README.md`.

The test must show three things, and `cd code && make test` must stay green:

- the exploiting transaction is **accepted** by the build as written;
- the same transaction is **refused** by the fixed build, with the toy's own error code;
- the honest transaction of the same shape is accepted by both (the control).

Read the value that fails. A transaction refused because a cell dep is missing or the
capacity is short proves nothing about the fix.

## 3. Ask a question

A concern without a transaction is a question. Questions are welcome as issues, and some of
them become entries.

## Where a class comes from

Many classes are first seen in a real script. Two rules about that:

- **If the script is deployed and holds funds, tell its maintainers in private first.** An
  entry here is written after the fix is live, never before. Do not open an issue or a pull
  request that describes an open hole in somebody else's script.
- **An entry describes the class, not the project.** Name a project only to credit a
  public issue, audit or fix, with a link.

## Credit

Whoever finds a class, or a hole in a fixed toy, is named in the entry and in the
[Credits](README.md#credits) section, with a link to the issue or pull request. Say in
your contribution how you want to be named, or that you do not.

## Style

Short sentences, plain words, no hype. Say what the script does, what the transaction is,
and what was run. Entries in other languages are welcome as `NAME.<language>.md` beside
the original, with a line saying which commit they translate.

## Licence

MIT. By contributing you agree that your contribution is under the same licence.
