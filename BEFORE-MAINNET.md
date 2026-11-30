# Before mainnet

中文: [上主网之前](BEFORE-MAINNET.zh-CN.md)

Twenty questions a project answers in writing before it holds other people's money on CKB
mainnet. Each one names a way a script can lose funds or stop working, and each can be
checked before launch.

## How to use it

- Answer each question in one or two sentences, and say how you checked: a test, a
  transaction, a line of code.
- "Does not apply" is an answer when it comes with the reason.
- "We do not know yet" is an honest answer. It tells you what to do before launch.
- Publish the answers next to your code. Users, funders and other builders can then read
  them.

Nobody approves this sheet. It is your own statement. It is not an audit and does not
replace one.

Where a question has an entry in this catalogue, the last column links it. The entry
explains the class and comes with a toy script and a test you can run.

## 1. Money: who can move it and where it can go

On CKB the size of a cell is money, and a lock is the only thing between a stranger and
that money.

| # | Question | What goes wrong without it | Entry |
| --- | --- | --- | --- |
| 1 | Who can move each cell your product holds, other than its owner? List every lock, and every path that needs no signature. | A lock that anyone can open still has a name. A token that names such a lock as its owner can be minted by anyone, and used to empty a pool. | [15](general/15-a-lock-anyone-can-open-is-an-owner-key.md) |
| 2 | When two of your cells are spent in one transaction, is each one paid? Or does one payment count for both? | Every copy of a script in a transaction sees the same outputs. Two sales can be settled with one payment. | [01](general/01-a-payment-sum-is-safe-only-against-itself.md) |
| 3 | What counts as "paid"? Does a payment pass if the output carries someone else's type script, or data? | Such a cell has the right size and the right owner, and the owner may never be able to spend it. | [02](general/02-a-typed-output-meets-the-capacity.md) |
| 4 | When a stranger is allowed to spend a user's cell (a claim, a pot, an order), can the stranger make the next cell smaller and keep the difference? | The script checks the rules of the action and forgets the size of the cell that comes out. | [07](general/07-capacity-is-unguarded-on-permissionless-actions.md) |
| 5 | Is there a state your funds can reach from which no transaction gets them out? | A script deployed under the wrong hash type, or a cell nobody is allowed to consume, locks funds for good. Nothing on chain can undo it. | |

## 2. Proofs, signatures and time

A check that runs is not a check that passed.

| # | Question | What goes wrong without it | Entry |
| --- | --- | --- | --- |
| 6 | When your script checks a proof or a signature, does it read the answer? Or does it only check that the checker did not fail? | Many verifiers return "no error" for a proof that is well formed and false. A script that looks only at the error accepts forged proofs. | [18](general/18-a-verifiers-answer-is-not-read.md) |
| 7 | Is every byte your script acts on signed by the person it binds? Which parts of the transaction can a relayer change after the user signed? | An action or a payee read from a witness that nobody signs can be swapped after signing, and nothing breaks. | [19](general/19-a-payee-read-from-a-witness-nobody-signs.md), [10](general/10-witnesses-by-output-index.md) |
| 8 | Does each time rule hold for every input, not for "some input"? Can an old block header make a deadline look open? | A relative time lock proves the age of its own input only. An old header makes a closed window look open. An epoch written with length zero can slip past a time lock. | [09](general/09-since-flags.md), [17](general/17-an-epoch-since-fraction-compares-unnormalized.md), [20](general/20-a-relative-since-read-from-another-input.md) |
| 9 | Can a signed message be used a second time: on the other network, with another script, or on another cell? | A voucher, a price or an approval that does not name the chain, the script and one spent cell is good forever, everywhere. | [21](general/21-a-signed-message-that-works-twice.md) |

## 3. What your script trusts

Anyone can create a cell that looks like yours. The lock of an output does not run when
the cell is created.

| # | Question | What goes wrong without it | Entry |
| --- | --- | --- | --- |
| 10 | How does your product know a cell is its own, and not a lookalike made by a stranger with the same code and the same data? | A product that finds its cells by shape accepts an imitation as the real thing: a fake order, a fake receipt, a fake reserve. | [22](general/22-a-cell-found-by-its-shape.md) |
| 11 | Which of your comparisons can fail open? What happens when the two sides have different lengths, or when both reads fail? | A 20 byte identity compared with a 32 byte hash is never equal, so a guard that refuses on equality lets everything through. Two failed reads compare as equal. | [03](general/03-a-truncated-compare-fails-open.md) |
| 12 | Can a read come back cut short and still be used? | A read into a buffer that is too small returns an error and fills the buffer anyway. A script that goes on treats part of the data as all of it. | [23](general/23-a-read-cut-short-is-used-anyway.md) |
| 13 | What happens with the largest input an honest user can build? | A script that runs out of memory or cycles on a large honest batch stops working with nobody attacking it. | [24](general/24-the-largest-honest-input.md) |

## 4. Who can change what runs

A script that can be upgraded is as safe as the key that upgrades it.

| # | Question | What goes wrong without it |
| --- | --- | --- |
| 14 | Who can replace the code your users' funds depend on? How many separate people must agree, and has the backup key ever been used? | Upgradable code is normal on CKB. The question is who decides, and whether users can see it happen. One key held by one person is one mistake away from every user's funds. |
| 15 | Which code does your product depend on that you did not write? How would you know, the same hour, if it changed or stopped? | When a script you depend on is upgraded, frozen or removed, your product changes or stops with it. Watching those cells is cheap. |
| 16 | Does the user see what they sign? If your server or keeper stops, can a user still get their funds out alone? | A product that needs its own server to release funds holds those funds, whatever the contract says. |

## 5. Testing, launch, and the day something goes wrong

| # | Question | What goes wrong without it | Entry |
| --- | --- | --- | --- |
| 17 | For each rule in your script, is there a test that fails when you remove the rule? | A test suite can be all green while a rule has no test at all. Remove each check, one at a time, and see whether a test notices. | [13](general/13-examples-are-not-properties.md) |
| 18 | Did the code run on testnet with real use for days? Are the bytes on mainnet the exact bytes you tested, and can someone else rebuild them from your source? | A fix made by hand on one network and not the other comes back on the next build. If nobody can rebuild your binary, nobody can check what runs. | |
| 19 | Who outside your team has read the code, and what did they find? | "Nobody yet" is a valid answer and users deserve to know it. An audit report with its findings is a better one. | |
| 20 | If funds start to move in the wrong way at 3 in the morning, who finds out, how, and what can they do? Where does a stranger send a private report? | Someone who finds a problem and has no private address to write to either waits or says it in public. A security contact costs nothing. | |

The review skill in [`skill/ckb-script-review`](skill/ckb-script-review/SKILL.md) has the
steps behind questions 17 and 18: mutation of every guard, and a reproducible build.

## What a project publishes

A short page next to the code, with these lines and then the twenty answers by number.

| Line | What goes there |
| --- | --- |
| Project | Name, and where it runs |
| Code | Repository and the exact commit |
| On chain | Code hash of each script on mainnet |
| Answered by | A name and a date |
| Read by others | Who, when, and a link to what they wrote, or "nobody yet" |
| Report a problem | A private address |
