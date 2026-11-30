# CKB script pitfalls

[![make test](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/actions/workflows/test.yml/badge.svg)](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/actions/workflows/test.yml)

Ways a Nervos CKB script goes wrong that have each cost somebody something, written
down so the next person does not pay for them again.

Every entry up to 17 was found in a real script and reproduced in the VM against that
script as it stood: 01 to 14 in scripts running on a public network, against the deployed
binary, 15 in a project's published source before its deployment, and 16 on a public test
network against the deployed binary. From 18 on, an entry is a class, shown on a toy script in
[`code/`](code/README.md) and not against a deployed one. Each comes with a
test that fails on the old code and passes on the corrected one, with a control beside
it. None of them is a theory. Most of them survived several review passes and a growing suite of example
tests before somebody asked the right question.

They are specific to how CKB works: a type script runs on inputs and on outputs, it
sees the whole transaction and nothing outside it, every instance in a transaction
reads the same outputs, capacity is money, and a lock that always succeeds is a
legitimate design. Solidity habits do not cover these.

Launching soon? [Before mainnet](BEFORE-MAINNET.md) is a one page sheet of twenty questions
to answer in writing first, each linked to its entry here.

## The rule that makes a review worth something

**Reproduce the hole against the script as it stands before you touch it.** Write the
test that describes the abuse, run it against the current binary, and watch it report
that the transaction was accepted. Then fix, and watch it fail. Then run the control: the
honest transaction of the same shape still passes.

Without that you deliver a plausible story and the other side has to believe you. With
it you deliver a fact. A test that only ever ran green proves nothing about what it
guards; several of the entries below were guarded by tests that could not fail.

## The catalogue

Numbered in the order they were found. Five of them, 04, 05, 06, 08 and 14, only make sense
against one particular script's structure, the Cells contracts, and sat out of this branch
until those were public; they are in [`case-study/`](case-study/README.md), each with a link
to its real test.

| # | Pitfall | The one-line version |
|---|---|---|
| [01](general/01-a-payment-sum-is-safe-only-against-itself.md) | A payment sum is safe only against itself | "Sum the outputs paying lock L and require at least X" is satisfied once for every script that asks |
| [02](general/02-a-typed-output-meets-the-capacity.md) | A typed output meets the capacity | A payment output with a hostile type script has the right capacity and cannot be spent |
| [03](general/03-a-truncated-compare-fails-open.md) | A truncated compare fails open | Twenty bytes never equal thirty-two, nor a molecule field's `as_slice()` the bytes it carries, so the guard admits everything |
| [04](case-study/04-a-new-cells-lock-is-not-pinned.md) | A new cell's lock is not pinned | Anyone registers a cell under an unspendable lock and its whole id range is frozen for ever |
| [05](case-study/05-the-sentinel-is-a-cell-too.md) | The sentinel is a cell too | "Id is zero" is not "the root": recycle it and any label can be minted at id zero |
| [06](case-study/06-a-commitment-is-public-the-moment-it-lands.md) | A commitment is public the moment it lands | Copy the thirty-two bytes, mature them on the same clock, and front-run the reveal |
| [07](general/07-capacity-is-unguarded-on-permissionless-actions.md) | Capacity is unguarded on permissionless actions | Pin every byte of data and leave the capacity free, and a stranger takes the rent |
| [08](case-study/08-a-deposit-paid-back-to-the-wrong-side.md) | A deposit paid back to the wrong side | A buyer paid the seller with the seller's own listing deposit; found as a real sale |
| [09](general/09-since-flags.md) | `since` flags | The metric and the relative bit live in the top byte; 0x40 is absolute time, 0xC0 relative |
| [10](general/10-witnesses-by-output-index.md) | Witnesses by output index | An output's witness is read through `Source::Input` indexing, and the order must be pinned |
| [11](general/11-queryiter-panics.md) | `QueryIter` panics | Fail-closed, but with the library's exit code, not yours |
| [12](general/12-comments-are-the-specification.md) | Comments are the specification | A comment that promises more than the code does is a defect; measure every "roughly" |
| [13](general/13-examples-are-not-properties.md) | Examples are not properties | 171 example tests missed a hole a 225-point grid found in one run |
| [14](case-study/14-a-child-cell-buys-its-own-future.md) | A child cell buys its own future | Permissionless renewal let a sub-name outlive its parent's change of hands |
| [15](general/15-a-lock-anyone-can-open-is-an-owner-key.md) | A lock anyone can open is an owner key | A token owned by a protocol's delegating lock is minted by whoever uses the protocol |
| [16](general/16-an-allowance-anyone-can-claim.md) | An allowance anyone can claim | Summed per owner, an allowance stated by a cell anyone can make cancels the owner's own cells |
| [17](general/17-an-epoch-since-fraction-compares-unnormalized.md) | An epoch `since` fraction compares unnormalized | A length-zero fraction, epoch + 0/0, compares equal to a real boundary of epoch + i/l and opens the lock early |
| [18](general/18-a-verifiers-answer-is-not-read.md) | A verifier's answer is not read | A proof check returns `Ok(false)` for a well formed proof that is false, and the script only propagates the error |
| [19](general/19-a-payee-read-from-a-witness-nobody-signs.md) | A payee read from a witness nobody signs | A term taken from a witness field no signature covers is chosen by whoever builds the transaction |
| [20](general/20-a-relative-since-read-from-another-input.md) | A relative `since` read from another input | A relative `since` proves the age of its own input; read from any input or the first, an old cell opens a new one |
| [21](general/21-a-signed-message-that-works-twice.md) | A signed message that works twice | A message that names the outputs and not the cell it spends is valid again for the owner's next cell |
| [22](general/22-a-cell-found-by-its-shape.md) | A cell found by its shape | A receipt recognised by its data layout is a receipt anyone can write; only a type script says who made a cell |
| [23](general/23-a-read-cut-short-is-used-anyway.md) | A read cut short is used anyway | A load into a buffer too small returns `LengthNotEnough` with the buffer filled; taken as success, the rest is never checked |
| [24](general/24-the-largest-honest-input.md) | The largest honest input | A script that copies its witness at every step runs out of heap on a large honest transaction and exits with -1 |

## Run them

[`code/`](code/README.md) holds a toy script per general entry, built twice, as first
written and with the correction, and a test per entry that runs the exploiting transaction
against both: accepted by the one, refused by the other with the named error code, and
the honest transaction accepted by both. `cd code && make test`.

## The review method

[`skill/ckb-script-review/SKILL.md`](skill/ckb-script-review/SKILL.md) is the method
that produced the catalogue, written as a skill for Claude Code: the questions to ask
of any CKB script, in the order they find things, the steps to run so that none of it
depends on memory (mutation, the readers on the host, fuzzing a proof with an oracle,
attacks against the deployed script that spend nothing, and more), and the discipline of
proof above. It is plain Markdown and reads as a checklist without the tool.

## Break the fixed toys

Every toy is built twice, and the fixed build is a claim: this class is closed here. If you
can build a transaction a fixed toy accepts and should not, the entry teaches a fix that
does not hold, and we want to know. Open an issue with the transaction, or a pull request
with the test. Your name goes in the entry and below.

Where each fixed toy stands. "Standing since" is the date of the last change to what the
fixed build accepts.

| Toy | Entries | Fixed build standing since | Broken before by |
| --- | --- | --- | --- |
| `timed-lock` | 09 | 2026-09-18 | nobody yet |
| `payload-type` | 10 | 2026-09-18 | nobody yet |
| `owned-type` | 03, 07 | 2026-11-05 | the maintainers ([#4](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/pull/4)) |
| `allowance-lock` | 16 | 2026-11-30 | the maintainers ([#4](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/pull/4)) |
| `epoch-lock` | 17 | 2026-11-07 | nobody yet |
| `fee-type` | 01, 02, 13 | 2026-11-30 | gpBlockchain ([#8](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/issues/8)), the maintainers ([#4](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/pull/4)) |
| `payout-lock` | 01, 02 | 2026-11-19 | gpBlockchain ([#8](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/issues/8)) |
| `delegate-vault` | 15 | 2026-11-19 | the maintainers ([#9](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/pull/9), [#4](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/pull/4)) |
| `list-lock` | 18 | 2026-11-30 | nobody yet |
| `order-type` | 19 | 2026-11-30 | the maintainers |
| `cooldown-lock` | 20 | 2026-11-30 | nobody yet |
| `keyed-lock` | 21 | 2026-11-30 | the maintainers |
| `receipt-vault` | 22 | 2026-11-30 | the maintainers |
| `frozen-type` | 23 | 2026-11-30 | nobody yet |
| `publish-lock` | 24 | 2026-11-30 | nobody yet |

## Contributing

An entry needs three things: the pattern, the transaction that exploits it, and the test
that catches it with its control. A concern without a transaction is a question, and
questions are welcome as issues. [CONTRIBUTING.md](CONTRIBUTING.md) has the steps and
[TEMPLATE.md](TEMPLATE.md) the shape of an entry.

If what you found is in a deployed script that holds funds, tell its maintainers in
private first. An entry is written after the fix is live.

## Credits

- **phroi**: the `since` values that cannot be compared, in entry
  [09](general/09-since-flags.md)
  ([ckb-devrel/ckb-proxy-locks#6](https://github.com/ckb-devrel/ckb-proxy-locks/issues/6)).
- **gpBlockchain**: two gaps in the fixed toys of entry
  [01](general/01-a-payment-sum-is-safe-only-against-itself.md)
  ([#8](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/issues/8), fixed in
  [#9](https://github.com/LusoCryptoLabs/ckb-script-pitfalls/pull/9)).

Maintained by LusoCryptoLabs. MIT.

中文: [上主网之前](BEFORE-MAINNET.zh-CN.md) (the launch sheet in Chinese).
