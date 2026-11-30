//! One test per pitfall, each in the same shape: the exploiting transaction is ACCEPTED by
//! the script as first written and REFUSED by the corrected one, with the error code the
//! entry names; and a control, the honest transaction of the same shape, passes on both.
//!
//! Run `make test` from `code/`. Every lock here is ckb-testtool's always-success with
//! distinct args, so a "wallet" is an args string and signing is not the subject.
use blake2b_ref::Blake2bBuilder;
use ckb_testtool::builtin::ALWAYS_SUCCESS;
use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::TransactionBuilder,
    packed::{BytesOpt, CellInput, CellOutput, Script, WitnessArgs},
    prelude::*,
};
use ckb_testtool::context::Context;
use tests::{load, Build};
use Build::{Fixed, Vulnerable};

const MAX_CYCLES: u64 = 50_000_000;
const CKB: u64 = 100_000_000;
/// What every input cell holds: plenty, so capacity is never the reason a test fails
/// unless the test is about capacity.
const CAP: u64 = 1_000 * CKB;

fn verify(ctx: &mut Context, tx: ckb_testtool::ckb_types::core::TransactionView) -> Result<u64, String> {
    let tx = ctx.complete_tx(tx);
    ctx.verify_tx(&tx, MAX_CYCLES).map_err(|e| format!("{e:?}"))
}

/// Assert the script failed FOR THE REASON under test, not merely that it failed.
fn refused(res: &Result<u64, String>, code: u8, what: &str) {
    let e = res.as_ref().err().unwrap_or_else(|| panic!("{what}: expected a failure, it passed"));
    assert!(e.contains(&format!("error code {code}")), "{what}: wanted error {code}, got {e}");
}

fn passed(res: &Result<u64, String>, what: &str) {
    assert!(res.is_ok(), "{what}: expected to pass, got {res:?}");
}

fn bytes_opt(b: &[u8]) -> BytesOpt {
    BytesOpt::new_builder().set(Some(Bytes::from(b.to_vec()).pack())).build()
}

fn blake2b_256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut h = Blake2bBuilder::new(32).personal(b"ckb-default-hash").build();
    h.update(b);
    h.finalize(&mut out);
    out
}

/// A lock that anyone can satisfy, told apart by its args. `wallet("alice")` is one
/// person, `wallet("treasury")` another; what matters is that their hashes differ.
fn wallet(ctx: &mut Context, who: &str) -> Script {
    let lock_op = ctx.deploy_cell(ALWAYS_SUCCESS.clone());
    ctx.build_script(&lock_op, Bytes::from(who.as_bytes().to_vec())).expect("lock")
}

// --- 01 and 02: fee-type ----------------------------------------------------------

/// An output paying the treasury: its capacity, whether a foreign type script is
/// attached to it (the shape of pitfall 02), and whether it carries data.
#[derive(Clone, Copy)]
struct Pay {
    ckb: u64,
    typed: bool,
    data: bool,
}

/// Spend one fee-type cell per entry of `fees` (each at its own fee, so each is its own
/// script group), paying the treasury as `pays` says. Returns the verifier's verdict.
fn fee_tx(build: Build, fees: &[u64], pays: &[Pay]) -> Result<u64, String> {
    let mut ctx = Context::default();
    let fee_op = ctx.deploy_cell(load(build, "fee-type"));
    let treasury = wallet(&mut ctx, "treasury");
    let treasury_hash = treasury.calc_script_hash();
    let holder = wallet(&mut ctx, "holder");
    let hostile = wallet(&mut ctx, "hostile-type");

    let mut inputs = Vec::new();
    for &fee in fees {
        let mut args = treasury_hash.as_bytes().to_vec();
        args.extend_from_slice(&(fee * CKB).to_le_bytes());
        let t = ctx.build_script(&fee_op, Bytes::from(args)).expect("fee type");
        let op = ctx.create_cell(
            CellOutput::new_builder().capacity(CAP.pack()).lock(holder.clone()).type_(Some(t).pack()).build(),
            Bytes::new(),
        );
        inputs.push(CellInput::new_builder().previous_output(op).build());
    }
    let mut outputs = Vec::new();
    let mut data = Vec::new();
    for p in pays {
        let b = CellOutput::new_builder().capacity((p.ckb * CKB).pack()).lock(treasury.clone());
        outputs.push(if p.typed { b.type_(Some(hostile.clone()).pack()).build() } else { b.build() });
        data.push(if p.data { Bytes::from(vec![0u8; 8]) } else { Bytes::new() }.pack());
    }
    // The holder's change, so a transaction paying nobody still has an output.
    outputs.push(CellOutput::new_builder().capacity((100 * CKB).pack()).lock(holder.clone()).build());
    data.push(Bytes::new().pack());
    let tx = TransactionBuilder::default()
        .inputs(inputs)
        .outputs(outputs)
        .outputs_data(data)
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p01_one_payment_answers_two_instances() {
    // Two cells at fees 100 and 50: two script groups reading the same outputs. One
    // output of 100 covers the larger fee. As first written, both instances are
    // satisfied and 50 CKB are never paid.
    let attack = |b| fee_tx(b, &[100, 50], &[Pay { ckb: 100, typed: false, data: false }]);
    passed(&attack(Vulnerable), "01 vulnerable: one output of 100 answers fees of 100 and 50");
    refused(&attack(Fixed), 3, "01 fixed: the total of 150 is demanded");
    // The control: paying both is accepted on either build.
    let honest = |b| fee_tx(b, &[100, 50], &[Pay { ckb: 150, typed: false, data: false }]);
    passed(&honest(Vulnerable), "01 control on vulnerable");
    passed(&honest(Fixed), "01 control on fixed");
}

// --- 01, the strictest form: payout-lock -------------------------------------------

/// Spend one payout-lock cell per entry of `batches` (each a distinct id, so each is its
/// own script group), all owing `recipient` exactly `pay` CKB. `recipient_outs` lists the
/// CKB of each output paid to the recipient. Returns the verifier's verdict.
fn payout_tx(build: Build, batches: &[u8], pay: u64, recipient_outs: &[u64]) -> Result<u64, String> {
    let mut ctx = Context::default();
    let lock_op = ctx.deploy_cell(load(build, "payout-lock"));
    let recipient = wallet(&mut ctx, "recipient");
    let recipient_hash = recipient.calc_script_hash();
    let holder = wallet(&mut ctx, "holder");

    let mut inputs = Vec::new();
    for &bid in batches {
        let mut args = [0u8; 72];
        args[0] = bid; // batch id: distinct per cell, so distinct lock, so distinct group
        args[32..64].copy_from_slice(recipient_hash.as_slice());
        args[64..72].copy_from_slice(&(pay * CKB).to_le_bytes());
        let lock = ctx.build_script(&lock_op, Bytes::from(args.to_vec())).expect("payout lock");
        let op = ctx.create_cell(
            CellOutput::new_builder().capacity(CAP.pack()).lock(lock).build(),
            Bytes::new(),
        );
        inputs.push(CellInput::new_builder().previous_output(op).build());
    }
    let mut outputs = Vec::new();
    for &c in recipient_outs {
        outputs.push(CellOutput::new_builder().capacity((c * CKB).pack()).lock(recipient.clone()).build());
    }
    // The holder's change, so a transaction has an output even when it pays the recipient once.
    outputs.push(CellOutput::new_builder().capacity((100 * CKB).pack()).lock(holder.clone()).build());
    let n = outputs.len();
    let tx = TransactionBuilder::default()
        .inputs(inputs)
        .outputs(outputs)
        .outputs_data(vec![Bytes::new().pack(); n])
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p01_one_output_answers_two_batches() {
    // The strictest form of 01: each instance requires EXACTLY ONE output paying the
    // recipient its amount. Two batches (two ids, two groups) owing the same recipient
    // the same 300, with ONE 300 output: each group finds that one output and is
    // satisfied, so the recipient is paid 300 where 600 was owed. Capacity is conserved,
    // so it holds on a real node; the fix (each batch must be the first input) refuses it.
    let attack = |b| payout_tx(b, &[1, 2], 300, &[300]);
    passed(&attack(Vulnerable), "01' vulnerable: one 300 output answers two batches");
    refused(&attack(Fixed), 4, "01' fixed: a batch must be the transaction's first input");
    // The control: a single honest batch passes on both builds. Paying the recipient
    // twice is refused by the exactly-one rule itself, which is why the shape is forced.
    let honest = |b| payout_tx(b, &[1], 300, &[300]);
    passed(&honest(Vulnerable), "01' control on vulnerable");
    passed(&honest(Fixed), "01' control on fixed");
}

#[test]
fn p01_two_cells_in_one_batch_are_one_group() {
    // Reported in ckb-script-pitfalls#8. Two cells under the SAME payout lock are one script
    // group, so the lock runs once for both. The first-input rule holds for the group's first
    // cell, and one 300 output then releases 600. The fix also requires exactly one cell in
    // the group.
    let attack = |b| payout_tx(b, &[1, 1], 300, &[300]);
    passed(&attack(Vulnerable), "01' vulnerable: one output releases two cells of one batch");
    refused(&attack(Fixed), 5, "01' fixed: one cell per batch");
    // The control: paying 600 to release two cells is still refused by exactly-one, and a
    // single cell passes on both builds.
    let honest = |b| payout_tx(b, &[1], 300, &[300]);
    passed(&honest(Vulnerable), "01' control on vulnerable");
    passed(&honest(Fixed), "01' control on fixed");
}

/// One payout cell, its recipient paid 300 CKB in an output that may carry a foreign type
/// or eight bytes of data.
fn payout_shaped(build: Build, typed: bool, data: bool) -> Result<u64, String> {
    let mut ctx = Context::default();
    let lock_op = ctx.deploy_cell(load(build, "payout-lock"));
    let recipient = wallet(&mut ctx, "recipient");
    let holder = wallet(&mut ctx, "holder");
    let hostile = wallet(&mut ctx, "hostile-type");
    let mut args = [0u8; 72];
    args[0] = 1;
    args[32..64].copy_from_slice(recipient.calc_script_hash().as_slice());
    args[64..72].copy_from_slice(&(300 * CKB).to_le_bytes());
    let lock = ctx.build_script(&lock_op, Bytes::from(args.to_vec())).expect("payout lock");
    let op = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(lock).build(), Bytes::new());
    let pay = CellOutput::new_builder().capacity((300 * CKB).pack()).lock(recipient);
    let pay = if typed { pay.type_(Some(hostile).pack()).build() } else { pay.build() };
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(op).build())
        .output(pay)
        .output_data(if data { Bytes::from(vec![0u8; 8]) } else { Bytes::new() }.pack())
        .output(CellOutput::new_builder().capacity((100 * CKB).pack()).lock(holder).build())
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p02_a_payout_counts_only_a_pure_output() {
    // The exactly-one payout has pitfall 02 too: an output with the right lock and capacity
    // but a foreign type, or data, is not CKB the recipient can spend.
    for (typed, data) in [(true, false), (false, true)] {
        passed(&payout_shaped(Vulnerable, typed, data), "02 payout vulnerable: a typed or data output counts");
        refused(&payout_shaped(Fixed, typed, data), 3, "02 payout fixed: only a pure output counts");
    }
    passed(&payout_shaped(Vulnerable, false, false), "02 payout control on vulnerable");
    passed(&payout_shaped(Fixed, false, false), "02 payout control on fixed");
}

/// Spend one fee-type cell per entry of `cells`, each `(treasury, fee)`, and pay each
/// treasury as `pays` says, each `(treasury, ckb)`, in pure outputs.
fn fee_tx_to(build: Build, cells: &[(&str, u64)], pays: &[(&str, u64)]) -> Result<u64, String> {
    let mut ctx = Context::default();
    let fee_op = ctx.deploy_cell(load(build, "fee-type"));
    let holder = wallet(&mut ctx, "holder");
    let mut inputs = Vec::new();
    for &(who, fee) in cells {
        let mut args = wallet(&mut ctx, who).calc_script_hash().as_bytes().to_vec();
        args.extend_from_slice(&(fee * CKB).to_le_bytes());
        let t = ctx.build_script(&fee_op, Bytes::from(args)).expect("fee type");
        let op = ctx.create_cell(
            CellOutput::new_builder().capacity(CAP.pack()).lock(holder.clone()).type_(Some(t).pack()).build(),
            Bytes::new(),
        );
        inputs.push(CellInput::new_builder().previous_output(op).build());
    }
    let mut outputs = Vec::new();
    for &(who, ckb) in pays {
        outputs.push(CellOutput::new_builder().capacity((ckb * CKB).pack()).lock(wallet(&mut ctx, who)).build());
    }
    outputs.push(CellOutput::new_builder().capacity((100 * CKB).pack()).lock(holder).build());
    let n = outputs.len();
    let tx = TransactionBuilder::default()
        .inputs(inputs)
        .outputs(outputs)
        .outputs_data(vec![Bytes::new().pack(); n])
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p01_each_treasury_is_owed_its_own_fees() {
    // Reported in ckb-script-pitfalls#8. Fees of 100 to one treasury and 150 to another, both
    // paid in full. Summing every fee, whoever it is owed to, makes each treasury demand 250,
    // and the honest transaction is refused. The fix sums only the fees owed to this treasury.
    let honest = |b| fee_tx_to(b, &[("treasury-a", 100), ("treasury-b", 150)], &[("treasury-a", 100), ("treasury-b", 150)]);
    passed(&honest(Vulnerable), "01 vulnerable: two treasuries paid in full");
    passed(&honest(Fixed), "01 fixed: two treasuries paid in full");
    // The controls: the sum still holds within one treasury, and across two each is checked.
    let one_short = |b| fee_tx_to(b, &[("treasury-a", 100), ("treasury-a", 50)], &[("treasury-a", 100)]);
    passed(&one_short(Vulnerable), "01 vulnerable: one output of 100 answers 100 and 50 to one treasury");
    refused(&one_short(Fixed), 3, "01 fixed: one treasury is owed 150");
    let b_short = |b| fee_tx_to(b, &[("treasury-a", 100), ("treasury-b", 150)], &[("treasury-a", 100), ("treasury-b", 149)]);
    refused(&b_short(Vulnerable), 3, "01 vulnerable: treasury b is short");
    refused(&b_short(Fixed), 3, "01 fixed: treasury b is short");
}

#[test]
fn p02_a_typed_output_meets_the_capacity() {
    // The fee output carries a foreign type script: right lock, right capacity, and the
    // treasury cannot spend it alone.
    let attack = |b| fee_tx(b, &[100], &[Pay { ckb: 100, typed: true, data: false }]);
    passed(&attack(Vulnerable), "02 vulnerable: a typed output counts as payment");
    refused(&attack(Fixed), 3, "02 fixed: only a pure output counts");
    let honest = |b| fee_tx(b, &[100], &[Pay { ckb: 100, typed: false, data: false }]);
    passed(&honest(Vulnerable), "02 control on vulnerable");
    passed(&honest(Fixed), "02 control on fixed");
}

// --- 03 and 07: owned-type --------------------------------------------------------

fn owner_prefix(s: &Script) -> [u8; 20] {
    let mut p = [0u8; 20];
    p.copy_from_slice(&s.calc_script_hash().as_bytes()[..20]);
    p
}

fn owned_data(owner: [u8; 20], value: u64) -> Bytes {
    let mut d = owner.to_vec();
    d.extend_from_slice(&value.to_le_bytes());
    Bytes::from(d)
}

/// Create one owned-type cell. `owner_is_cell_lock` sets the owner to the prefix of the
/// cell's own always-success lock, which is the value pitfall 03's guard exists to refuse.
fn create_tx(build: Build, owner_is_cell_lock: bool) -> Result<u64, String> {
    let mut ctx = Context::default();
    let type_op = ctx.deploy_cell(load(build, "owned-type"));
    let t = ctx.build_script(&type_op, Bytes::new()).expect("type");
    let cell_lock = wallet(&mut ctx, "the-cell-lock");
    let alice = wallet(&mut ctx, "alice");
    let owner = if owner_is_cell_lock { owner_prefix(&cell_lock) } else { owner_prefix(&alice) };
    // Alice pays for the cell from a plain cell of hers.
    let funding = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(alice.clone()).build(), Bytes::new());
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(funding).build())
        .output(CellOutput::new_builder().capacity((200 * CKB).pack()).lock(cell_lock).type_(Some(t).pack()).build())
        .output_data(owned_data(owner, 1).pack())
        .build();
    verify(&mut ctx, tx)
}

/// One owned-type cell (owner alice, value 1, capacity `cap_in`) acted on by `signer`
/// with `action`, leaving a cell with `value_out` and `cap_out`.
fn act_tx(build: Build, action: &[u8], signer: &str, owner_is_cell_lock: bool, cap_in: u64, cap_out: u64, value_out: u64) -> Result<u64, String> {
    let mut ctx = Context::default();
    let type_op = ctx.deploy_cell(load(build, "owned-type"));
    let t = ctx.build_script(&type_op, Bytes::new()).expect("type");
    let cell_lock = wallet(&mut ctx, "the-cell-lock");
    let alice = wallet(&mut ctx, "alice");
    let who = wallet(&mut ctx, signer);
    let owner = if owner_is_cell_lock { owner_prefix(&cell_lock) } else { owner_prefix(&alice) };
    let cell = ctx.create_cell(
        CellOutput::new_builder().capacity(cap_in.pack()).lock(cell_lock.clone()).type_(Some(t.clone()).pack()).build(),
        owned_data(owner, 1),
    );
    let signers_cell = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(who.clone()).build(), Bytes::new());
    let witness = WitnessArgs::new_builder().input_type(bytes_opt(action)).build().as_bytes().pack();
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(cell).build())
        .input(CellInput::new_builder().previous_output(signers_cell).build())
        .output(CellOutput::new_builder().capacity(cap_out.pack()).lock(cell_lock).type_(Some(t).pack()).build())
        .output_data(owned_data(owner, value_out).pack())
        // The signer's change; the difference between cap_in and cap_out lands here.
        .output(CellOutput::new_builder().capacity((CAP + cap_in - cap_out).pack()).lock(who).build())
        .output_data(Bytes::new().pack())
        .witness(witness)
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p03_a_truncated_compare_fails_open() {
    // The owner is the cell's own always-success lock, which the guard is there to refuse.
    passed(&create_tx(Vulnerable, true), "03 vulnerable: 20 bytes never equal 32, the guard never fires");
    refused(&create_tx(Fixed, true), 4, "03 fixed: the prefix compare refuses it");
    passed(&create_tx(Vulnerable, false), "03 control on vulnerable");
    passed(&create_tx(Fixed, false), "03 control on fixed");
    // And what such a cell is: public property. A stranger's edit is authorized by the
    // cell's own input, because that input carries the always-success lock the owner
    // field names. The fixed build never lets the cell exist, so only the vulnerable
    // build has this consequence.
    passed(
        &act_tx(Vulnerable, b"edit", "mallory", true, 200 * CKB, 200 * CKB, 1),
        "03 consequence: anyone edits a cell owned by the always-success lock",
    );
    // For an honestly owned cell, a stranger's edit is refused on both.
    refused(&act_tx(Vulnerable, b"edit", "mallory", false, 200 * CKB, 200 * CKB, 1), 8, "03 stranger edit on vulnerable");
    refused(&act_tx(Fixed, b"edit", "mallory", false, 200 * CKB, 200 * CKB, 1), 8, "03 stranger edit on fixed");
}

#[test]
fn p07_capacity_is_unguarded_on_permissionless_actions() {
    // A stranger bumps the value (allowed) and leaves the cell with less capacity than it
    // had (the owner's rent), keeping the difference as change.
    let attack = |b| act_tx(b, b"bump", "mallory", false, 200 * CKB, 100 * CKB, 2);
    passed(&attack(Vulnerable), "07 vulnerable: every byte of data pinned, the money free");
    refused(&attack(Fixed), 5, "07 fixed: the surviving cell may not shrink");
    let honest = |b| act_tx(b, b"bump", "mallory", false, 200 * CKB, 200 * CKB, 2);
    passed(&honest(Vulnerable), "07 control on vulnerable");
    passed(&honest(Fixed), "07 control on fixed");
}

/// 03 through molecule, on the host: a `Bytes` field's `as_slice()` keeps its four length
/// bytes, so it never equals the bytes it carries, and a placeholder check written over it
/// never fires. `raw_data()` is the field's content. The control: a real signature is no
/// placeholder either way.
#[test]
fn p03_molecule_bytes_keep_their_length() {
    const PLACEHOLDER: [u8; 65] = [0; 65];
    let vulnerable = |w: &WitnessArgs| w.lock().to_opt().map(|l| l.as_slice() == &PLACEHOLDER[..]).unwrap_or(false);
    let fixed = |w: &WitnessArgs| w.lock().to_opt().map(|l| l.raw_data()).as_deref() == Some(&PLACEHOLDER[..]);
    let empty = WitnessArgs::new_builder().lock(bytes_opt(&PLACEHOLDER)).build();
    assert_eq!(empty.lock().to_opt().unwrap().as_slice().len(), 4 + 65, "03: the length, then the bytes");
    assert!(!vulnerable(&empty), "03: over as_slice() the placeholder is never seen");
    assert!(fixed(&empty), "03: over raw_data() it is");
    let signed = WitnessArgs::new_builder().lock(bytes_opt(&[7; 65])).build();
    assert!(!vulnerable(&signed) && !fixed(&signed), "03 control: a signature is no placeholder");
}

// --- 09: timed-lock ---------------------------------------------------------------

fn timed_tx(build: Build, unlock_at: u64, since: u64) -> Result<u64, String> {
    let mut ctx = Context::default();
    let lock_op = ctx.deploy_cell(load(build, "timed-lock"));
    let lock = ctx.build_script(&lock_op, Bytes::from(unlock_at.to_le_bytes().to_vec())).expect("lock");
    let bob = wallet(&mut ctx, "bob");
    let cell = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(lock).build(), Bytes::new());
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().since(since.pack()).previous_output(cell).build())
        .output(CellOutput::new_builder().capacity(CAP.pack()).lock(bob).build())
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p09_since_flags() {
    let unlock_at: u64 = 1_800_000_000;
    let absolute = (0x40u64 << 56) | unlock_at;
    let relative = (0xC0u64 << 56) | unlock_at;
    // A relative timestamp carrying the same number: the low bits pass the comparison,
    // and consensus reads it as "this input is unlock_at seconds old", not a date.
    passed(&timed_tx(Vulnerable, unlock_at, relative), "09 vulnerable: the flags are never read");
    refused(&timed_tx(Fixed, unlock_at, relative), 3, "09 fixed: not an absolute timestamp");
    passed(&timed_tx(Vulnerable, unlock_at, absolute), "09 control on vulnerable");
    passed(&timed_tx(Fixed, unlock_at, absolute), "09 control on fixed");
    // And the boundary, to the second, on the fixed build.
    refused(&timed_tx(Fixed, unlock_at, absolute - 1), 2, "09 one second early");
    passed(&timed_tx(Fixed, unlock_at, absolute + 1), "09 one second late");
    // An input with no since at all. The fixed build refuses it for its flag; the
    // vulnerable one only because its value, 0, happens to be early.
    refused(&timed_tx(Fixed, unlock_at, 0), 3, "09 fixed: no since at all");
    refused(&timed_tx(Vulnerable, unlock_at, 0), 2, "09 vulnerable: no since, early by value only");
}

/// The same pitfall through ckb-std's `Since`, as phroi found it in a deployed time lock
/// (ckb-devrel/ckb-proxy-locks#6): two values that cannot be compared (no since against an
/// absolute timestamp, or a relative one against it) are neither less nor greater, so a
/// check written as `if since.lt(&until) { refuse }` lets them through. `ge` is false for
/// them, so `if !since.ge(&until) { refuse }` holds, and so does reading the flags first.
#[test]
fn p09_since_that_cannot_be_compared() {
    use ckb_std::since::Since;
    let until = Since::from_timestamp(1_000, true).unwrap();
    for (what, since) in [("no since", Since::new(0)), ("relative", Since::from_timestamp(2_000, false).unwrap())] {
        assert_eq!(since.partial_cmp(&until), None, "09 {what}: cannot be compared");
        assert!(!since.lt(&until), "09 {what}: `lt` is false, so a check on `lt` lets it through");
        assert!(!since.ge(&until), "09 {what}: `ge` is false too, so a check on `ge` refuses it");
    }
    // The control: an absolute timestamp after `until` compares, and passes both ways.
    let later = Since::from_timestamp(2_000, true).unwrap();
    assert!(!later.lt(&until) && later.ge(&until), "09 control: a later absolute timestamp");
}

// --- 10: payload-type -------------------------------------------------------------

/// Two payload cells created from one plain input, with the witness list in the given
/// order. The honest order puts each payload at its cell's output index.
fn payload_tx(payloads: [&[u8]; 2], witness_order: [usize; 2]) -> Result<u64, String> {
    let mut ctx = Context::default();
    let type_op = ctx.deploy_cell(load(Fixed, "payload-type"));
    let t = ctx.build_script(&type_op, Bytes::new()).expect("type");
    let alice = wallet(&mut ctx, "alice");
    let funding = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(alice.clone()).build(), Bytes::new());
    let mut tb = TransactionBuilder::default().input(CellInput::new_builder().previous_output(funding).build());
    for p in payloads {
        tb = tb
            .output(CellOutput::new_builder().capacity((200 * CKB).pack()).lock(alice.clone()).type_(Some(t.clone()).pack()).build())
            .output_data(Bytes::from(blake2b_256(p).to_vec()).pack());
    }
    for &k in &witness_order {
        tb = tb.witness(WitnessArgs::new_builder().output_type(bytes_opt(payloads[k])).build().as_bytes().pack());
    }
    verify(&mut ctx, tb.build())
}

#[test]
fn p10_witnesses_by_output_index() {
    // More outputs than inputs: the second output's witness is at index 1, past the one
    // input. The list is padded to the output count and it passes.
    passed(&payload_tx([b"first", b"second"], [0, 1]), "10 payloads at their output indices");
    // The same two payloads swapped: each cell's data no longer matches the slot at its
    // own index, so the convention fails closed.
    refused(&payload_tx([b"first", b"second"], [1, 0]), 3, "10 payloads in the wrong slots");
}

// --- 13: a property instead of examples -------------------------------------------

#[test]
fn p13_the_fee_rule_as_a_property() {
    // Over a grid rather than a list: the fixed script accepts exactly when the treasury
    // is paid at least the fee in a PURE output. The same grid run against the
    // vulnerable build names every point where it disagrees, which is how a property
    // proves it can catch what it claims to.
    let fees = [1u64, 63, 100, 1_000];
    let mut wrong_on_vulnerable = Vec::new();
    for &fee in &fees {
        for paid in [fee - 1, fee, fee + 1] {
            for typed in [false, true] {
                let should_pass = !typed && paid >= fee;
                let fixed = fee_tx(Fixed, &[fee], &[Pay { ckb: paid, typed, data: false }]).is_ok();
                assert_eq!(fixed, should_pass, "fixed build at fee {fee}, paid {paid}, typed {typed}");
                let vulnerable = fee_tx(Vulnerable, &[fee], &[Pay { ckb: paid, typed, data: false }]).is_ok();
                if vulnerable != should_pass {
                    wrong_on_vulnerable.push((fee, paid, typed));
                }
            }
        }
    }
    // Every typed-and-sufficient point is wrongly accepted by the vulnerable build, and
    // nothing else is.
    assert_eq!(wrong_on_vulnerable.len(), fees.len() * 2, "the vulnerable build is wrong at {wrong_on_vulnerable:?}");
    assert!(wrong_on_vulnerable.iter().all(|&(fee, paid, typed)| typed && paid >= fee));
}

// --- 15: delegate-vault -----------------------------------------------------------

/// Data hash of the mainnet xUDT code cell (out point
/// 0xc07844ce21b38e4b071dd0e1ee3b0e27afd8d7532491327f39b786343f558ab7:0), whose bytes are
/// committed as `tests/bin/xudt`.
const XUDT_DATA_HASH: [u8; 32] = [
    0x50, 0xbd, 0x8d, 0x66, 0x80, 0xb8, 0xb9, 0xcf, 0x98, 0xb7, 0x3f, 0x3c, 0x08, 0xfa, 0xf8, 0xb2,
    0xa2, 0x19, 0x14, 0x31, 0x19, 0x54, 0x11, 0x8a, 0xd6, 0x60, 0x9b, 0xe6, 0xe7, 0x8a, 0x1b, 0x95,
];

fn xudt() -> Bytes {
    let b = std::fs::read("bin/xudt").expect("tests/bin/xudt");
    assert_eq!(blake2b_256(&b), XUDT_DATA_HASH, "tests/bin/xudt must be the mainnet xUDT, byte for byte");
    Bytes::from(b)
}

/// Whose lock hash the minted token names as its owner.
#[derive(Clone, Copy)]
enum Owner {
    TheVaultLock,
    Somebody,
}

/// A stranger tops a vault up by one CKB. With `mint`, the same transaction also creates
/// 10^24 units of a token owned by the given lock.
fn topup_tx(build: Build, mint: Option<Owner>) -> Result<u64, String> {
    let mut ctx = Context::default();
    let vault_op = ctx.deploy_cell(load(build, "delegate-vault"));
    let xudt_op = ctx.deploy_cell(xudt());
    let id = [7u8; 32];
    let role = |r: u8| {
        let mut a = vec![r];
        a.extend_from_slice(&id);
        Bytes::from(a)
    };
    let vault_type = ctx.build_script(&vault_op, role(0)).expect("vault type");
    let vault_lock = ctx.build_script(&vault_op, role(1)).expect("vault lock");
    let stranger = wallet(&mut ctx, "stranger");

    let vault_in = ctx.create_cell(
        CellOutput::new_builder().capacity(CAP.pack()).lock(vault_lock.clone()).type_(Some(vault_type.clone()).pack()).build(),
        Bytes::new(),
    );
    let cash = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(stranger.clone()).build(), Bytes::new());
    let mut tb = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(vault_in).build())
        .input(CellInput::new_builder().previous_output(cash).build())
        .output(CellOutput::new_builder().capacity((CAP + CKB).pack()).lock(vault_lock.clone()).type_(Some(vault_type).pack()).build())
        .output_data(Bytes::new().pack())
        .output(CellOutput::new_builder().capacity((CAP - 300 * CKB).pack()).lock(stranger.clone()).build())
        .output_data(Bytes::new().pack());
    if let Some(owner) = mint {
        let owner_hash = match owner {
            Owner::TheVaultLock => blake2b_256(vault_lock.as_slice()),
            Owner::Somebody => blake2b_256(wallet(&mut ctx, "somebody").as_slice()),
        };
        let mut args = owner_hash.to_vec();
        args.extend_from_slice(&[0; 4]); // xUDT flags: none
        let token = ctx
            .build_script_with_hash_type(&xudt_op, ckb_testtool::ckb_types::core::ScriptHashType::Data1, Bytes::from(args))
            .expect("token");
        tb = tb
            .output(CellOutput::new_builder().capacity((200 * CKB).pack()).lock(stranger).type_(Some(token).pack()).build())
            .output_data(Bytes::from(10u128.pow(24).to_le_bytes().to_vec()).pack());
    }
    verify(&mut ctx, tb.build())
}

#[test]
fn p15_a_lock_anyone_can_open_is_an_owner_key() {
    // The vault lock is in every top-up, and anyone may top up. A token naming that lock as
    // its owner is in owner mode in every such transaction: a stranger mints it at will.
    let attack = |b| topup_tx(b, Some(Owner::TheVaultLock));
    passed(&attack(Vulnerable), "15 vulnerable: a top-up mints a token owned by the vault lock");
    refused(&attack(Fixed), 5, "15 fixed: a vault transaction may not raise a supply");
    // Controls. The honest top-up passes on both builds.
    let honest = |b| topup_tx(b, None);
    passed(&honest(Vulnerable), "15 control on vulnerable");
    passed(&honest(Fixed), "15 control on fixed");
    // The same mint naming a lock that is not in the transaction fails on both, so it was
    // the vault lock that opened owner mode, not a gap in the harness.
    for b in [Vulnerable, Fixed] {
        assert!(topup_tx(b, Some(Owner::Somebody)).is_err(), "15 [{b:?}]: a mint without owner mode must fail");
    }
}

// --- 16: allowance-lock -----------------------------------------------------------

/// A cell under `allowance-lock` for `owner`, holding `capacity` and allowing `allowance`.
fn allowance_cell(ctx: &mut Context, code: &ckb_testtool::ckb_types::packed::OutPoint, owner: &Script, allowance: u64, capacity: u64) -> ckb_testtool::ckb_types::packed::OutPoint {
    let mut args = blake2b_256(owner.as_slice()).to_vec();
    args.extend_from_slice(&allowance.to_le_bytes());
    let lock = ctx.build_script(code, Bytes::from(args)).expect("lock");
    ctx.create_cell(CellOutput::new_builder().capacity(capacity.pack()).lock(lock).build(), Bytes::new())
}

/// Alice's cell (1,000 CKB, allowing 1 CKB) and, when `made`, one Mallory made for Alice
/// (100 CKB, allowing everything), spent together with these outputs.
fn allowance_tx(build: Build, made: bool, to_alice: u64, to_mallory: u64) -> Result<u64, String> {
    allowance_tx_with(build, made, to_alice, to_mallory, Bytes::new())
}

/// The same, with `alice_data` in the cell that pays Alice back.
fn allowance_tx_with(build: Build, made: bool, to_alice: u64, to_mallory: u64, alice_data: Bytes) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "allowance-lock"));
    let alice = wallet(&mut ctx, "alice");
    let mallory = wallet(&mut ctx, "mallory");
    let mut b = TransactionBuilder::default().input(CellInput::new_builder().previous_output(allowance_cell(&mut ctx, &code, &alice, CKB, CAP)).build());
    if made {
        b = b.input(CellInput::new_builder().previous_output(allowance_cell(&mut ctx, &code, &alice, u64::MAX, 100 * CKB)).build());
    }
    for (lock, capacity, data) in [(alice, to_alice, alice_data), (mallory, to_mallory, Bytes::new())] {
        if capacity > 0 {
            b = b.output(CellOutput::new_builder().capacity(capacity.pack()).lock(lock).build()).output_data(data.pack());
        }
    }
    verify(&mut ctx, b.build())
}

#[test]
fn p16_an_allowance_anyone_can_claim() {
    // Mallory's cell for Alice allows more than it holds; beside Alice's real cell, the sum of
    // allowances covers both, and Alice's 1,000 CKB go to Mallory.
    passed(&allowance_tx(Vulnerable, true, 0, CAP + 100 * CKB), "16 vulnerable: Alice's cell taken");
    refused(&allowance_tx(Fixed, true, 0, CAP + 100 * CKB), 2, "16 fixed: an allowance counts up to its own cell's CKB");
    // The controls: Alice paid back what her cell holds, less its own allowance, with Mallory's
    // cell beside it or not, passes on both builds.
    for build in [Vulnerable, Fixed] {
        passed(&allowance_tx(build, true, CAP - CKB, 100 * CKB), "16 control: Alice paid, Mallory's cell back to Mallory");
        passed(&allowance_tx(build, false, CAP - CKB, 0), "16 control: Alice's cell alone, paid back");
        refused(&allowance_tx(build, false, CAP - CKB - 1, 0), 2, "16 control: a shannon over the allowance");
    }
}

// --- What a generic attack pass found in the corrected toys ---------------------------
//
// Each toy above is corrected for the pitfall it shows. A pass of generic attacks over their
// honest transactions (skim a payee, move an output under the builder's lock, attach a type
// or data to a payment; 2026-11-05) found four more holes in the corrected builds, none of
// them the pitfall under study. Three are closed in both builds and their tests run on both;
// the fourth is part of pitfall 02's correction. Each attack is refused with its own code and
// the honest transaction of the same shape passes.

#[test]
fn fee_type_a_payment_with_data_is_not_paid() {
    // The treasury's output carries eight bytes of data: right lock, right capacity, and not
    // CKB a wallet counts. Pitfall 02's correction must refuse it as it refuses a type.
    let attack = |b| fee_tx(b, &[100], &[Pay { ckb: 100, typed: false, data: true }]);
    passed(&attack(Vulnerable), "02 vulnerable: any output under the treasury lock counts");
    refused(&attack(Fixed), 3, "02 fixed: an output with data is not a pure payment");
    let honest = |b| fee_tx(b, &[100], &[Pay { ckb: 100, typed: false, data: false }]);
    passed(&honest(Fixed), "02 control on fixed: the pure payment");
}

#[test]
fn allowance_lock_a_payback_with_data_is_not_paid() {
    for build in [Vulnerable, Fixed] {
        refused(&allowance_tx_with(build, false, CAP - CKB, 0, Bytes::from(vec![0u8; 8])), 2, "16: Alice paid back in a cell with data");
        passed(&allowance_tx_with(build, false, CAP - CKB, 0, Bytes::new()), "16 control: Alice paid back in a plain cell");
    }
}

/// A stranger bumps Alice's owned cell and leaves it under Mallory's lock when `moved`.
fn bump_to(build: Build, moved: bool) -> Result<u64, String> {
    let mut ctx = Context::default();
    let type_op = ctx.deploy_cell(load(build, "owned-type"));
    let t = ctx.build_script(&type_op, Bytes::new()).expect("type");
    let cell_lock = wallet(&mut ctx, "the-cell-lock");
    let alice = wallet(&mut ctx, "alice");
    let mallory = wallet(&mut ctx, "mallory");
    let out_lock = if moved { mallory } else { cell_lock.clone() };
    let cell = ctx.create_cell(
        CellOutput::new_builder().capacity((200 * CKB).pack()).lock(cell_lock).type_(Some(t.clone()).pack()).build(),
        owned_data(owner_prefix(&alice), 1),
    );
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(cell).build())
        .output(CellOutput::new_builder().capacity((200 * CKB).pack()).lock(out_lock).type_(Some(t).pack()).build())
        .output_data(owned_data(owner_prefix(&alice), 2).pack())
        .witness(WitnessArgs::new_builder().input_type(bytes_opt(b"bump")).build().as_bytes().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn owned_type_a_bump_keeps_the_lock() {
    // Under Mallory's lock, Alice could no longer spend her cell to edit it, and nothing in the
    // type lets the cell be destroyed: her 200 CKB would stay frozen.
    for build in [Vulnerable, Fixed] {
        refused(&bump_to(build, true), 10, "a stranger's bump moves the cell under his lock");
        passed(&bump_to(build, false), "control: the bump that keeps the lock");
    }
}

/// A stranger tops the vault up and leaves it under the stranger's lock when `moved`.
fn vault_topup_to(build: Build, moved: bool) -> Result<u64, String> {
    let mut ctx = Context::default();
    let vault_op = ctx.deploy_cell(load(build, "delegate-vault"));
    let role = |r: u8| {
        let mut a = vec![r];
        a.extend_from_slice(&[7u8; 32]);
        Bytes::from(a)
    };
    let vault_type = ctx.build_script(&vault_op, role(0)).expect("vault type");
    let vault_lock = ctx.build_script(&vault_op, role(1)).expect("vault lock");
    let stranger = wallet(&mut ctx, "stranger");
    let vault_in = ctx.create_cell(
        CellOutput::new_builder().capacity(CAP.pack()).lock(vault_lock.clone()).type_(Some(vault_type.clone()).pack()).build(),
        Bytes::new(),
    );
    let cash = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(stranger.clone()).build(), Bytes::new());
    let out_lock = if moved { stranger.clone() } else { vault_lock };
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(vault_in).build())
        .input(CellInput::new_builder().previous_output(cash).build())
        .output(CellOutput::new_builder().capacity((CAP + CKB).pack()).lock(out_lock).type_(Some(vault_type).pack()).build())
        .output_data(Bytes::new().pack())
        .output(CellOutput::new_builder().capacity((CAP - 300 * CKB).pack()).lock(stranger).build())
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn delegate_vault_a_topup_keeps_the_lock() {
    // Under the payer's lock the vault is the payer's to keep: nobody else can top it up.
    for build in [Vulnerable, Fixed] {
        refused(&vault_topup_to(build, true), 6, "a top-up moves the vault under the payer's lock");
        passed(&vault_topup_to(build, false), "control: the top-up that keeps the lock");
    }
}

/// A stranger tops the vault up by one CKB and, with `stray`, also spends a plain cell of 500
/// CKB that someone sent to the vault lock, taking its capacity as change.
fn vault_topup_with_stray(build: Build, stray: bool) -> Result<u64, String> {
    let mut ctx = Context::default();
    let vault_op = ctx.deploy_cell(load(build, "delegate-vault"));
    let role = |r: u8| {
        let mut a = vec![r];
        a.extend_from_slice(&[7u8; 32]);
        Bytes::from(a)
    };
    let vault_type = ctx.build_script(&vault_op, role(0)).expect("vault type");
    let vault_lock = ctx.build_script(&vault_op, role(1)).expect("vault lock");
    let stranger = wallet(&mut ctx, "stranger");
    let vault_in = ctx.create_cell(
        CellOutput::new_builder().capacity(CAP.pack()).lock(vault_lock.clone()).type_(Some(vault_type.clone()).pack()).build(),
        Bytes::new(),
    );
    let cash = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(stranger.clone()).build(), Bytes::new());
    let mut tb = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(vault_in).build())
        .input(CellInput::new_builder().previous_output(cash).build());
    let mut change = CAP - 300 * CKB;
    if stray {
        let op = ctx.create_cell(CellOutput::new_builder().capacity((500 * CKB).pack()).lock(vault_lock.clone()).build(), Bytes::new());
        tb = tb.input(CellInput::new_builder().previous_output(op).build());
        change += 500 * CKB;
    }
    let tx = tb
        .output(CellOutput::new_builder().capacity((CAP + CKB).pack()).lock(vault_lock).type_(Some(vault_type).pack()).build())
        .output_data(Bytes::new().pack())
        .output(CellOutput::new_builder().capacity(change.pack()).lock(stranger).build())
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn delegate_vault_the_lock_opens_only_the_vault() {
    // Found on the fixed build by an automated attack search. The lock opens every cell under it once a
    // vault is among the inputs, and the type judges only the vault. A plain cell sent to the
    // vault lock is taken by whoever tops up next. The fix opens only cells that carry the
    // vault type; a plain cell under this lock stays where it is.
    passed(&vault_topup_with_stray(Vulnerable, true), "vulnerable: a top-up sweeps a plain cell under the vault lock");
    refused(&vault_topup_with_stray(Fixed, true), 7, "fixed: the lock opens only the vault");
    for build in [Vulnerable, Fixed] {
        passed(&vault_topup_with_stray(build, false), "control: the plain top-up");
    }
}

// --- 17: epoch-lock ---------------------------------------------------------------

/// An absolute EpochNumberWithFraction since value: top byte 0x20, then length, index, number.
fn epoch(number: u64, index: u64, length: u64) -> u64 {
    (0x20u64 << 56) | (length << 40) | (index << 24) | number
}

fn epoch_tx(build: Build, boundary: u64, since: u64) -> Result<u64, String> {
    let mut ctx = Context::default();
    let lock_op = ctx.deploy_cell(load(build, "epoch-lock"));
    let lock = ctx.build_script(&lock_op, Bytes::from(boundary.to_le_bytes().to_vec())).expect("lock");
    let bob = wallet(&mut ctx, "bob");
    let cell = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(lock).build(), Bytes::new());
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().since(since.pack()).previous_output(cell).build())
        .output(CellOutput::new_builder().capacity(CAP.pack()).lock(bob).build())
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p17_epoch_since_fraction_compares_unnormalized() {
    let boundary = epoch(1000, 1, 2); // the cell opens at epoch 1000 + 1/2
    let zero = epoch(1000, 0, 0); // the exploit: a length-zero fraction
    let on_time = epoch(1000, 1, 2); // exactly the boundary
    let early = epoch(1000, 0, 1); // 1000 + 0/1, genuinely before the boundary
    let later = epoch(1001, 0, 1); // a whole epoch later

    // The pitfall: 1000 + 0/0 is read as the start of epoch 1000 and opens the lock early.
    passed(&epoch_tx(Vulnerable, boundary, zero), "17 vulnerable: 1000 + 0/0 opens early");
    refused(&epoch_tx(Fixed, boundary, zero), 3, "17 fixed: a length-zero fraction is refused");

    // The control: the comparison is otherwise sound on both builds.
    passed(&epoch_tx(Vulnerable, boundary, on_time), "17 control: on time, vulnerable");
    passed(&epoch_tx(Fixed, boundary, on_time), "17 control: on time, fixed");
    refused(&epoch_tx(Vulnerable, boundary, early), 2, "17 vulnerable: a real early fraction is still refused");
    refused(&epoch_tx(Fixed, boundary, early), 2, "17 fixed: a real early fraction is refused");
    passed(&epoch_tx(Vulnerable, boundary, later), "17 control: a later epoch, vulnerable");
    passed(&epoch_tx(Fixed, boundary, later), "17 control: a later epoch, fixed");
}

// --- 18: list-lock ----------------------------------------------------------------

fn list_hash(personal: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut h = Blake2bBuilder::new(32).personal(personal).build();
    for p in parts {
        h.update(p);
    }
    h.finalize(&mut out);
    out
}

fn list_leaf(index: u64, owner: &Script, amount: u64) -> [u8; 32] {
    list_hash(b"pitfall-18-leaf", &[&index.to_le_bytes(), owner.calc_script_hash().as_slice(), &amount.to_le_bytes()])
}

/// A pool of 1,000 CKB for a list of two claims: Alice 100 CKB, then Bob 200 CKB. `who`
/// claims `amount` as the first claim, with Alice's proof (her sibling is Bob's leaf, on the
/// right) and `side` as that step's side byte: 0 is the well formed one.
fn list_tx(build: Build, who: &str, amount: u64, side: u8) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "list-lock"));
    let alice = wallet(&mut ctx, "alice");
    let bob = wallet(&mut ctx, "bob");
    let claimant = wallet(&mut ctx, who);
    let (first, second) = (list_leaf(0, &alice, 100 * CKB), list_leaf(1, &bob, 200 * CKB));
    let root = list_hash(b"pitfall-18-pair", &[&first, &second]);
    let lock = ctx.build_script(&code, Bytes::from(root.to_vec())).expect("lock");
    let pool = ctx.create_cell(
        CellOutput::new_builder().capacity(CAP.pack()).lock(lock.clone()).build(),
        Bytes::from(0u64.to_le_bytes().to_vec()),
    );
    let mut claim = claimant.calc_script_hash().as_bytes().to_vec();
    claim.extend_from_slice(&amount.to_le_bytes());
    claim.push(side);
    claim.extend_from_slice(&second);
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(pool).build())
        .output(CellOutput::new_builder().capacity((CAP - amount).pack()).lock(lock).build())
        .output_data(Bytes::from(1u64.to_le_bytes().to_vec()).pack())
        .output(CellOutput::new_builder().capacity(amount.pack()).lock(claimant).build())
        .output_data(Bytes::new().pack())
        .witness(WitnessArgs::new_builder().lock(bytes_opt(&claim)).build().as_bytes().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p18_a_verifiers_answer_is_not_read() {
    // Mallory is not on the list. Her proof is Alice's: it parses, and it does not lead from
    // her leaf to the root. The check answers Ok(false), and nothing reads the answer.
    let attack = |b| list_tx(b, "mallory", 900 * CKB, 0);
    passed(&attack(Vulnerable), "18 vulnerable: a false proof that parses pays 900 CKB");
    refused(&attack(Fixed), 3, "18 fixed: the answer is read");
    // The controls. Alice's claim, with the same proof, is true and passes on both builds.
    // A proof that does not parse is refused on both: the vulnerable build does run the
    // check, and its error is all it listens to.
    for build in [Vulnerable, Fixed] {
        passed(&list_tx(build, "alice", 100 * CKB, 0), "18 control: the listed claim");
        refused(&list_tx(build, "mallory", 900 * CKB, 7), 2, "18 control: a proof that does not parse");
    }
    // And Alice with an amount she is not listed for is false too, on the fixed build.
    refused(&list_tx(Fixed, "alice", 101 * CKB, 0), 3, "18 fixed: Alice for 101 CKB");
}

// --- 19: order-type ---------------------------------------------------------------

/// Alice's order: a cell of 1,000 CKB for 300 CKB. Mallory fills it. The witness of the
/// order's input names `named` as the owner to pay, and 300 CKB go to `paid`.
fn order_tx(build: Build, named: &str, paid: &str) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "order-type"));
    let order_type = ctx.build_script(&code, Bytes::new()).expect("type");
    let open = wallet(&mut ctx, "opens-for-anyone");
    let alice = wallet(&mut ctx, "alice");
    let mallory = wallet(&mut ctx, "mallory");
    let named = wallet(&mut ctx, named);
    let paid = wallet(&mut ctx, paid);
    let mut data = alice.calc_script_hash().as_bytes().to_vec();
    data.extend_from_slice(&(300 * CKB).to_le_bytes());
    let order = ctx.create_cell(
        CellOutput::new_builder().capacity(CAP.pack()).lock(open).type_(Some(order_type).pack()).build(),
        Bytes::from(data),
    );
    let cash = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(mallory.clone()).build(), Bytes::new());
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(order).build())
        .input(CellInput::new_builder().previous_output(cash).build())
        .output(CellOutput::new_builder().capacity((300 * CKB).pack()).lock(paid).build())
        .output_data(Bytes::new().pack())
        // What the filler keeps: the order's 1,000 CKB and the change.
        .output(CellOutput::new_builder().capacity((2 * CAP - 300 * CKB).pack()).lock(mallory).build())
        .output_data(Bytes::new().pack())
        .witness(WitnessArgs::new_builder().input_type(bytes_opt(named.calc_script_hash().as_slice())).build().as_bytes().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p19_a_payee_read_from_a_witness_nobody_signs() {
    // Mallory fills Alice's order, writes her own lock hash in the witness and pays herself.
    let attack = |b| order_tx(b, "mallory", "mallory");
    passed(&attack(Vulnerable), "19 vulnerable: the filler names herself and takes the order for nothing");
    refused(&attack(Fixed), 3, "19 fixed: the owner in the cell's data is not paid");
    // The controls: the fill that names and pays Alice passes on both builds, and one that
    // names Alice and pays Mallory is refused on both, so the payment is checked either way.
    for build in [Vulnerable, Fixed] {
        passed(&order_tx(build, "alice", "alice"), "19 control: Alice named and paid");
        refused(&order_tx(build, "alice", "mallory"), 3, "19 control: Alice named, Mallory paid");
    }
}

// --- 20: cooldown-lock ------------------------------------------------------------

/// A relative `since` of `blocks` blocks.
fn blocks_old(blocks: u64) -> u64 {
    ckb_std::since::Since::from_block_number(blocks, false).expect("since").as_u64()
}

/// A cell under `cooldown-lock` with a delay of 100 blocks, spent with `since` on its own
/// input. With `beside`, a plain cell of Mallory's is spent in the same transaction with
/// that `since`.
fn cooldown_tx(build: Build, since: u64, beside: Option<u64>) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "cooldown-lock"));
    let lock = ctx.build_script(&code, Bytes::from(100u64.to_le_bytes().to_vec())).expect("lock");
    let mallory = wallet(&mut ctx, "mallory");
    let cell = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(lock).build(), Bytes::new());
    let mut b = TransactionBuilder::default().input(CellInput::new_builder().since(since.pack()).previous_output(cell).build());
    let mut total = CAP;
    if let Some(other) = beside {
        let old = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(mallory.clone()).build(), Bytes::new());
        b = b.input(CellInput::new_builder().since(other.pack()).previous_output(old).build());
        total += CAP;
    }
    let tx = b
        .output(CellOutput::new_builder().capacity(total.pack()).lock(mallory).build())
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p20_a_relative_since_read_from_another_input() {
    // The cooldown cell carries no since at all. Mallory's own cell, 100 blocks old, is
    // spent beside it and carries the since the lock looks for.
    let attack = |b| cooldown_tx(b, 0, Some(blocks_old(100)));
    passed(&attack(Vulnerable), "20 vulnerable: another input's since opens the cell");
    refused(&attack(Fixed), 3, "20 fixed: the cell's own input carries no since");
    for build in [Vulnerable, Fixed] {
        // The controls: the cell's own since at the delay passes, alone or beside another
        // input; one block short is refused, and so is no since at all.
        passed(&cooldown_tx(build, blocks_old(100), None), "20 control: the cell's own since");
        passed(&cooldown_tx(build, blocks_old(100), Some(0)), "20 control: the cell's own since, beside a plain input");
        refused(&cooldown_tx(build, blocks_old(99), None), 3, "20 control: one block short");
        refused(&cooldown_tx(build, 0, None), 3, "20 control: no since");
        refused(&cooldown_tx(build, 0, Some(blocks_old(99))), 3, "20 control: another input, one block short");
    }
}

// --- 21: keyed-lock ---------------------------------------------------------------

/// Alice holds two cells of 1,000 CKB under `keyed-lock`. She authorizes one payment of
/// 1,000 CKB to Bob from cell `authorized`. The transaction spends cell `spent` with that
/// witness and sends the 1,000 CKB to `to`.
fn keyed_tx(build: Build, authorized: usize, spent: usize, to: &str) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "keyed-lock"));
    let key = [0xA1u8; 32];
    let lock = ctx.build_script(&code, Bytes::from(key.to_vec())).expect("lock");
    let bob = wallet(&mut ctx, "bob");
    let to = wallet(&mut ctx, to);
    let cells: Vec<_> = (0..2)
        .map(|_| ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(lock.clone()).build(), Bytes::new()))
        .collect();
    assert_ne!(cells[0].as_slice(), cells[1].as_slice(), "two cells, two out points");

    // What Alice authorized: her key, the cell she spends (the fixed build's message names
    // it; as first written the message does not), and the output paying Bob.
    let payment = CellOutput::new_builder().capacity(CAP.pack()).lock(bob).build();
    let mut message = key.to_vec();
    if build == Fixed {
        message.extend_from_slice(cells[authorized].as_slice());
    }
    message.extend_from_slice(payment.as_slice());
    message.extend_from_slice(&0u64.to_le_bytes());
    let witness = WitnessArgs::new_builder().lock(bytes_opt(&blake2b_256(&message))).build();

    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(cells[spent].clone()).build())
        .output(CellOutput::new_builder().capacity(CAP.pack()).lock(to).build())
        .output_data(Bytes::new().pack())
        .witness(witness.as_bytes().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p21_a_signed_message_that_works_twice() {
    // Alice authorized one payment to Bob, from her first cell. The same witness, byte for
    // byte, spends her second cell to Bob as well.
    let replay = |b| keyed_tx(b, 0, 1, "bob");
    passed(&replay(Vulnerable), "21 vulnerable: the witness for one cell spends the other");
    refused(&replay(Fixed), 3, "21 fixed: the message names the first cell");
    for build in [Vulnerable, Fixed] {
        // The controls: the payment as authorized passes, from either cell when that is the
        // cell named; the same witness over another output is refused, so the message is
        // checked on both builds.
        passed(&keyed_tx(build, 0, 0, "bob"), "21 control: the payment Alice authorized");
        passed(&keyed_tx(build, 1, 1, "bob"), "21 control: the same from her second cell, authorized for it");
        refused(&keyed_tx(build, 0, 0, "mallory"), 3, "21 control: the witness with another payee");
    }
}

// --- 22: receipt-vault ------------------------------------------------------------

/// What is spent beside the vault.
#[derive(Clone, Copy)]
enum Beside {
    /// A receipt for 900 CKB that carries the issuer's type, held by Alice.
    Issued,
    /// A cell Mallory made with the same forty bytes of data and no type.
    Imitated,
    /// A plain cell of Mallory's, with no data.
    Plain,
}

/// A vault of 1,000 CKB and one cell of 100 CKB spent beside it. The vault goes on with
/// 100 CKB and the holder of the other cell takes 1,000 CKB.
fn receipt_tx(build: Build, beside: Beside) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "receipt-vault"));
    // The issuer's type script. In the test it is a script that always succeeds, with args
    // of its own: the vault only needs its hash, and issuing is not the subject here.
    let issuer = wallet(&mut ctx, "receipt-issuer");
    let issuer_hash = issuer.calc_script_hash();
    let vault_lock = ctx.build_script(&code, issuer_hash.as_bytes()).expect("lock");
    let vault = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(vault_lock.clone()).build(), Bytes::new());

    let mut receipt = issuer_hash.as_bytes().to_vec();
    receipt.extend_from_slice(&(900 * CKB).to_le_bytes());
    let holder = wallet(&mut ctx, if matches!(beside, Beside::Issued) { "alice" } else { "mallory" });
    let cell = CellOutput::new_builder().capacity((100 * CKB).pack()).lock(holder.clone());
    let other = match beside {
        Beside::Issued => ctx.create_cell(cell.type_(Some(issuer).pack()).build(), Bytes::from(receipt)),
        Beside::Imitated => ctx.create_cell(cell.build(), Bytes::from(receipt)),
        Beside::Plain => ctx.create_cell(cell.build(), Bytes::new()),
    };
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(vault).build())
        .input(CellInput::new_builder().previous_output(other).build())
        .output(CellOutput::new_builder().capacity((100 * CKB).pack()).lock(vault_lock).build())
        .output_data(Bytes::new().pack())
        .output(CellOutput::new_builder().capacity(CAP.pack()).lock(holder).build())
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p22_a_cell_found_by_its_shape() {
    // Mallory's cell has the data of a receipt for 900 CKB and nothing else of one.
    let attack = |b| receipt_tx(b, Beside::Imitated);
    passed(&attack(Vulnerable), "22 vulnerable: forty bytes of data redeem 900 CKB");
    refused(&attack(Fixed), 3, "22 fixed: a cell without the issuer's type is no receipt");
    for build in [Vulnerable, Fixed] {
        // The controls: the issued receipt is redeemed on both builds, and a cell with no
        // data opens nothing on either, so the vulnerable build does ask for a receipt.
        passed(&receipt_tx(build, Beside::Issued), "22 control: the issued receipt");
        refused(&receipt_tx(build, Beside::Plain), 3, "22 control: no receipt at all");
    }
}

// --- 23: frozen-type --------------------------------------------------------------

/// A record of `len` bytes moved from Alice to Bob. With `change`, the byte at that offset
/// is different in the output.
fn frozen_tx(build: Build, len: usize, change: Option<usize>) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "frozen-type"));
    let frozen = ctx.build_script(&code, Bytes::new()).expect("type");
    let alice = wallet(&mut ctx, "alice");
    let bob = wallet(&mut ctx, "bob");
    let before: Vec<u8> = (0..len).map(|i| i as u8).collect();
    let mut after = before.clone();
    if let Some(at) = change {
        after[at] = !after[at];
    }
    let cell = ctx.create_cell(
        CellOutput::new_builder().capacity(CAP.pack()).lock(alice).type_(Some(frozen.clone()).pack()).build(),
        Bytes::from(before),
    );
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(cell).build())
        .output(CellOutput::new_builder().capacity(CAP.pack()).lock(bob).type_(Some(frozen).pack()).build())
        .output_data(Bytes::from(after).pack())
        .build();
    verify(&mut ctx, tx)
}

/// A record of `len` bytes created by Alice from a plain cell of hers.
fn frozen_create(build: Build, len: usize) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "frozen-type"));
    let frozen = ctx.build_script(&code, Bytes::new()).expect("type");
    let alice = wallet(&mut ctx, "alice");
    let funding = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(alice.clone()).build(), Bytes::new());
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(funding).build())
        .output(CellOutput::new_builder().capacity(CAP.pack()).lock(alice).type_(Some(frozen).pack()).build())
        .output_data(Bytes::from((0..len).map(|i| i as u8).collect::<Vec<u8>>()).pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn p23_a_read_cut_short_is_used_anyway() {
    // A record of 160 bytes, 32 more than the script's buffer, with byte 150 rewritten.
    let attack = |b| frozen_tx(b, 160, Some(150));
    passed(&attack(Vulnerable), "23 vulnerable: byte 150 of a frozen record is rewritten");
    refused(&attack(Fixed), 3, "23 fixed: a record that does not fit the buffer is refused");
    for build in [Vulnerable, Fixed] {
        // The controls: the longest record that fits moves unchanged on both builds, and a
        // change in it is refused on both, at its first byte and at its last.
        passed(&frozen_tx(build, 128, None), "23 control: 128 bytes, unchanged");
        refused(&frozen_tx(build, 128, Some(0)), 2, "23 control: the first byte changed");
        refused(&frozen_tx(build, 128, Some(127)), 2, "23 control: the last byte changed");
    }
    // The compare itself works on the vulnerable build, over the bytes it read: the same
    // long record with byte 100 rewritten is refused as changed. Only the tail is unseen.
    refused(&frozen_tx(Vulnerable, 160, Some(100)), 2, "23 vulnerable: a change inside the first 128 bytes");
    refused(&frozen_tx(Vulnerable, 160, Some(127)), 2, "23 vulnerable: the last byte it read");
    passed(&frozen_tx(Vulnerable, 160, Some(128)), "23 vulnerable: the first byte it did not read");
    // The refusal runs on creation too: with the fix no record longer than the buffer exists.
    passed(&frozen_create(Vulnerable, 160), "23 vulnerable: a record of 160 bytes is created");
    refused(&frozen_create(Fixed, 160), 3, "23 fixed: a record of 160 bytes cannot be created");
    for build in [Vulnerable, Fixed] {
        passed(&frozen_create(build, 128), "23 control: a record of 128 bytes is created");
    }
}

// --- 24: publish-lock -------------------------------------------------------------

/// Alice's bond of 1,000 CKB for a document of `len` bytes, opened by Alice with a document
/// in the witness: the one committed to, or with `wrong` one that differs in its last byte.
fn publish_tx(build: Build, len: usize, wrong: bool) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "publish-lock"));
    let alice = wallet(&mut ctx, "alice");
    let document: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let mut args = alice.calc_script_hash().as_bytes().to_vec();
    args.extend_from_slice(&blake2b_256(&document));
    let lock = ctx.build_script(&code, Bytes::from(args)).expect("lock");
    let bond = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(lock).build(), Bytes::new());
    let cash = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(alice.clone()).build(), Bytes::new());
    let mut shown = document;
    if wrong {
        *shown.last_mut().expect("a document") ^= 1;
    }
    let tx = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(bond).build())
        .input(CellInput::new_builder().previous_output(cash).build())
        .output(CellOutput::new_builder().capacity((2 * CAP).pack()).lock(alice).build())
        .output_data(Bytes::new().pack())
        .witness(WitnessArgs::new_builder().lock(bytes_opt(&shown)).build().as_bytes().pack())
        .build();
    verify(&mut ctx, tx)
}

/// The script ran out of heap: the allocator fails, the panic handler exits with -1.
fn out_of_heap(res: &Result<u64, String>, what: &str) {
    let e = res.as_ref().err().unwrap_or_else(|| panic!("{what}: expected a failure, it passed"));
    assert!(e.contains("error code -1 "), "{what}: wanted exit -1, got {e}");
}

#[test]
fn p24_the_largest_honest_input() {
    const KB: usize = 1024;
    // The honest transaction with a document of 200 KB, which fits a transaction with room
    // to spare. As first written the script runs out of heap and Alice cannot open her bond.
    out_of_heap(&publish_tx(Vulnerable, 200 * KB, false), "24 vulnerable: the honest document of 200 KB");
    passed(&publish_tx(Fixed, 200 * KB, false), "24 fixed: the same transaction, the witness read in place");
    // The controls. The same transaction with a document of 64 KB passes on both builds, so
    // nothing but the size is wrong with the large one. A document that is not the one
    // committed to is refused by name on both, and at 200 KB on the fixed build.
    for build in [Vulnerable, Fixed] {
        passed(&publish_tx(build, 64 * KB, false), "24 control: 64 KB");
        refused(&publish_tx(build, 64 * KB, true), 4, "24 control: another document of 64 KB");
    }
    refused(&publish_tx(Fixed, 200 * KB, true), 4, "24 fixed: another document of 200 KB");
    // Where each build stops, measured: as first written between 64 KB and 80 KB, and with
    // the witness read in place between 250 KB and 256 KB. The heap is still the limit.
    out_of_heap(&publish_tx(Vulnerable, 80 * KB, false), "24 vulnerable: 80 KB");
    passed(&publish_tx(Fixed, 250 * KB, false), "24 fixed: 250 KB");
    out_of_heap(&publish_tx(Fixed, 256 * KB, false), "24 fixed: 256 KB");
}

// --- What the same attacks found in the toys of 18 to 24 ------------------------------
//
// The generic attacks above, run over the toys of entries 18 to 24 (2026-11-30), found two
// holes that are not the pitfall under study. Both are closed in both builds, so their tests
// run on both: the attack is refused with its own code and the honest transaction passes.

/// Alice redeems her issued receipt for 900 CKB against a vault of 1,000 CKB. With `kept`,
/// the receipt is also among the outputs, under the same type and with the same data.
fn receipt_kept_tx(build: Build, kept: bool) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "receipt-vault"));
    let issuer = wallet(&mut ctx, "receipt-issuer");
    let issuer_hash = issuer.calc_script_hash();
    let vault_lock = ctx.build_script(&code, issuer_hash.as_bytes()).expect("lock");
    let alice = wallet(&mut ctx, "alice");
    let vault = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(vault_lock.clone()).build(), Bytes::new());
    let mut data = issuer_hash.as_bytes().to_vec();
    data.extend_from_slice(&(900 * CKB).to_le_bytes());
    let receipt = CellOutput::new_builder().capacity((100 * CKB).pack()).lock(alice.clone()).type_(Some(issuer).pack()).build();
    let spent = ctx.create_cell(receipt.clone(), Bytes::from(data.clone()));
    let mut b = TransactionBuilder::default()
        .input(CellInput::new_builder().previous_output(vault).build())
        .input(CellInput::new_builder().previous_output(spent).build())
        .output(CellOutput::new_builder().capacity((100 * CKB).pack()).lock(vault_lock).build())
        .output_data(Bytes::new().pack());
    let mut to_alice = CAP;
    if kept {
        b = b.output(receipt).output_data(Bytes::from(data).pack());
        to_alice -= 100 * CKB;
    }
    let tx = b
        .output(CellOutput::new_builder().capacity(to_alice.pack()).lock(alice).build())
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn receipt_vault_a_redeemed_receipt_is_gone() {
    // The issuer's type in these tests lets a receipt go from an input to an output, as any
    // type that allows a receipt to change hands does. Alice takes her 900 CKB and leaves
    // with the receipt, to redeem it again. The vault cannot leave that to a script it does
    // not know: it refuses a transaction with the issuer's type among the outputs.
    for build in [Vulnerable, Fixed] {
        refused(&receipt_kept_tx(build, true), 5, "22: a receipt redeemed and kept");
        passed(&receipt_kept_tx(build, false), "22 control: a receipt redeemed and gone");
    }
}

/// Alice's two orders, each a cell of 1,000 CKB for 300 CKB. The first names the order code
/// by its type hash and the second by its data hash, as a code cell with a type script can be
/// named either way. Mallory fills those chosen and pays Alice `paid` CKB in one output.
fn two_orders_tx(build: Build, first: bool, second: bool, paid: u64) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "order-type"));
    let by_type = ctx.build_script(&code, Bytes::new()).expect("type");
    let by_data = ctx
        .build_script_with_hash_type(&code, ckb_testtool::ckb_types::core::ScriptHashType::Data1, Bytes::new())
        .expect("type");
    assert_ne!(by_type.code_hash().as_slice(), by_data.code_hash().as_slice(), "one code, two code hashes");
    let open = wallet(&mut ctx, "opens-for-anyone");
    let alice = wallet(&mut ctx, "alice");
    let mallory = wallet(&mut ctx, "mallory");
    let mut data = alice.calc_script_hash().as_bytes().to_vec();
    data.extend_from_slice(&(300 * CKB).to_le_bytes());
    // The vulnerable build reads the payee from the witness of each order's input.
    let names_alice = WitnessArgs::new_builder().input_type(bytes_opt(alice.calc_script_hash().as_slice())).build().as_bytes();
    let mut b = TransactionBuilder::default();
    let mut total = CAP;
    for (wanted, order_type) in [(first, by_type), (second, by_data)] {
        if wanted {
            let order = ctx.create_cell(
                CellOutput::new_builder().capacity(CAP.pack()).lock(open.clone()).type_(Some(order_type).pack()).build(),
                Bytes::from(data.clone()),
            );
            b = b.input(CellInput::new_builder().previous_output(order).build()).witness(names_alice.pack());
            total += CAP;
        }
    }
    let cash = ctx.create_cell(CellOutput::new_builder().capacity(CAP.pack()).lock(mallory.clone()).build(), Bytes::new());
    let tx = b
        .input(CellInput::new_builder().previous_output(cash).build())
        .output(CellOutput::new_builder().capacity((paid * CKB).pack()).lock(alice).build())
        .output_data(Bytes::new().pack())
        .output(CellOutput::new_builder().capacity((total - paid * CKB).pack()).lock(mallory).build())
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn order_type_one_payment_answers_one_order() {
    // Entry 01 inside the toy of 19. The toy counted the inputs carrying its code hash and
    // allowed one. The same code under its other hash is another code hash, so the count saw
    // one order where there were two, and one payment of 300 CKB filled both. The order must
    // now be the transaction's first input, which only one cell can be.
    for build in [Vulnerable, Fixed] {
        refused(&two_orders_tx(build, true, true, 300), 5, "19: one payment of 300 fills two orders");
        // The controls: each order alone is filled for its 300 CKB, so both ways of naming
        // the code run here and the refusal is the rule's. The trade is the one entry 01
        // names: two orders paid in full no longer share a transaction either.
        passed(&two_orders_tx(build, true, false, 300), "19 control: the order by type hash, alone");
        passed(&two_orders_tx(build, false, true, 300), "19 control: the order by data hash, alone");
        refused(&two_orders_tx(build, true, true, 600), 5, "19: two orders paid in full, one transaction");
    }
}

// --- One code, two code hashes ----------------------------------------------------
//
// A code cell that has a type script can be named by the hash of its data or by the hash of
// that type script. The two are different code hashes, so the same code with the same args is
// two scripts and two groups. A toy that counts "the cells of this code" by code hash and hash
// type misses the cells that name it the other way (entry 01). Each toy that counts or groups
// is run here against that shape (2026-11-30): three accepted it and are corrected, the others
// refuse it and their tests stay as pins.

/// The script `build_script` gives, naming the code by its data hash instead.
fn by_data(ctx: &mut Context, code: &ckb_testtool::ckb_types::packed::OutPoint, args: Bytes) -> Script {
    ctx.build_script_with_hash_type(code, ckb_testtool::ckb_types::core::ScriptHashType::Data1, args).expect("script")
}

fn plain_cell(ctx: &mut Context, lock: &Script, capacity: u64) -> CellInput {
    let op = ctx.create_cell(CellOutput::new_builder().capacity(capacity.pack()).lock(lock.clone()).build(), Bytes::new());
    CellInput::new_builder().previous_output(op).build()
}

fn plain_output(lock: &Script, capacity: u64) -> CellOutput {
    CellOutput::new_builder().capacity(capacity.pack()).lock(lock.clone()).build()
}

/// Two cells of Alice under `allowance-lock`, 1,000 CKB each and each allowing 1 CKB, one
/// naming the code by type hash and one by data hash. Alice is paid back `to_alice`.
fn allowance_two_references(build: Build, to_alice: u64) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "allowance-lock"));
    let alice = wallet(&mut ctx, "alice");
    let mallory = wallet(&mut ctx, "mallory");
    let mut args = blake2b_256(alice.as_slice()).to_vec();
    args.extend_from_slice(&CKB.to_le_bytes());
    let one = ctx.build_script(&code, Bytes::from(args.clone())).expect("lock");
    let other = by_data(&mut ctx, &code, Bytes::from(args));
    let tx = TransactionBuilder::default()
        .input(plain_cell(&mut ctx, &one, CAP))
        .input(plain_cell(&mut ctx, &other, CAP))
        .output(plain_output(&alice, to_alice))
        .output_data(Bytes::new().pack())
        .output(plain_output(&mallory, 2 * CAP - to_alice))
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn allowance_lock_one_code_two_code_hashes() {
    // Each lock summed the cells of its own code hash and read all of Alice's outputs: 999 CKB
    // answered both, and her other 1,000 CKB went to the builder. The sum now takes every
    // input whose lock runs this code, however it names it. Both builds: it is entry 01.
    for build in [Vulnerable, Fixed] {
        refused(&allowance_two_references(build, CAP - CKB), 2, "16: one payback answers two cells, one per code hash");
        passed(&allowance_two_references(build, 2 * (CAP - CKB)), "16 control: both cells paid back");
        refused(&allowance_two_references(build, 2 * (CAP - CKB) - 1), 2, "16 control: a shannon short of both");
    }
}

/// Two fee-type cells owing one treasury 100 CKB and 50 CKB, the first naming the code by type
/// hash and the second by data hash. The treasury is paid `paid` CKB in one pure output.
fn fee_two_references(build: Build, paid: u64) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "fee-type"));
    let treasury = wallet(&mut ctx, "treasury");
    let holder = wallet(&mut ctx, "holder");
    let args = |fee: u64| {
        let mut a = treasury.calc_script_hash().as_bytes().to_vec();
        a.extend_from_slice(&(fee * CKB).to_le_bytes());
        Bytes::from(a)
    };
    let one = ctx.build_script(&code, args(100)).expect("type");
    let other = by_data(&mut ctx, &code, args(50));
    let mut b = TransactionBuilder::default();
    for t in [one, other] {
        let op = ctx.create_cell(
            CellOutput::new_builder().capacity(CAP.pack()).lock(holder.clone()).type_(Some(t).pack()).build(),
            Bytes::new(),
        );
        b = b.input(CellInput::new_builder().previous_output(op).build());
    }
    let tx = b
        .output(plain_output(&treasury, paid * CKB))
        .output_data(Bytes::new().pack())
        .output(plain_output(&holder, 100 * CKB))
        .output_data(Bytes::new().pack())
        .build();
    verify(&mut ctx, tx)
}

#[test]
fn fee_type_one_code_two_code_hashes() {
    // Entry 01's own attack, with the two cells naming the code two ways. The corrected sum
    // walked the inputs of its own code hash, so each instance saw one fee and 100 CKB
    // answered 100 and 50. It now takes every input whose type runs this code.
    passed(&fee_two_references(Vulnerable, 100), "01 vulnerable: one output of 100 answers fees of 100 and 50");
    refused(&fee_two_references(Fixed, 100), 3, "01 fixed: the total of 150 is demanded across both code hashes");
    for build in [Vulnerable, Fixed] {
        passed(&fee_two_references(build, 150), "01 control: both fees paid");
    }
}

/// One cell of 1,000 CKB under `keyed-lock` per entry of `cells`, each `(key byte, named by
/// data hash)`, all spent in one transaction whose only output pays Bob 1,000 CKB. Every cell
/// carries its own valid witness for that output.
fn keyed_cells_tx(build: Build, cells: &[(u8, bool)]) -> Result<u64, String> {
    let mut ctx = Context::default();
    let code = ctx.deploy_cell(load(build, "keyed-lock"));
    let bob = wallet(&mut ctx, "bob");
    let payment = plain_output(&bob, CAP);
    let mut b = TransactionBuilder::default();
    for &(k, data) in cells {
        let key = [k; 32];
        let lock = if data {
            by_data(&mut ctx, &code, Bytes::from(key.to_vec()))
        } else {
            ctx.build_script(&code, Bytes::from(key.to_vec())).expect("lock")
        };
        let input = plain_cell(&mut ctx, &lock, CAP);
        let mut message = key.to_vec();
        if build == Fixed {
            message.extend_from_slice(input.previous_output().as_slice());
        }
        message.extend_from_slice(payment.as_slice());
        message.extend_from_slice(&0u64.to_le_bytes());
        b = b.input(input).witness(WitnessArgs::new_builder().lock(bytes_opt(&blake2b_256(&message))).build().as_bytes().pack());
    }
    let tx = b.output(payment).output_data(Bytes::new().pack()).build();
    verify(&mut ctx, tx)
}

#[test]
fn keyed_lock_two_authorizations_one_payment() {
    // Two authorizations of the same payment to Bob, each for its own cell, put in one
    // transaction: Bob is paid 1,000 CKB once and the other 1,000 CKB are left as fee. The toy
    // allowed one cell per lock, which stops neither a second key nor the same key under the
    // code's other hash. The cell must now be the transaction's first input. Both builds.
    for build in [Vulnerable, Fixed] {
        refused(&keyed_cells_tx(build, &[(0xA1, false), (0xA1, true)]), 5, "21: one key under two code hashes");
        refused(&keyed_cells_tx(build, &[(0xA1, false), (0xB2, false)]), 5, "21: two keys");
        refused(&keyed_cells_tx(build, &[(0xA1, false), (0xA1, false)]), 4, "21 control: two cells of one lock");
        passed(&keyed_cells_tx(build, &[(0xA1, false)]), "21 control: one cell, by type hash");
        passed(&keyed_cells_tx(build, &[(0xA1, true)]), "21 control: one cell, by data hash");
    }
}

#[test]
fn payout_lock_one_code_two_code_hashes() {
    // A pin: the same batch under the two code hashes, one 300 output. The first-input rule
    // does not count, so it refuses the second cell whatever it is called.
    for build in [Vulnerable, Fixed] {
        let mut ctx = Context::default();
        let code = ctx.deploy_cell(load(build, "payout-lock"));
        let recipient = wallet(&mut ctx, "recipient");
        let holder = wallet(&mut ctx, "holder");
        let mut args = [0u8; 72];
        args[0] = 1;
        args[32..64].copy_from_slice(recipient.calc_script_hash().as_slice());
        args[64..72].copy_from_slice(&(300 * CKB).to_le_bytes());
        let one = ctx.build_script(&code, Bytes::from(args.to_vec())).expect("lock");
        let other = by_data(&mut ctx, &code, Bytes::from(args.to_vec()));
        let tx = |ctx: &mut Context, locks: &[&Script]| {
            let mut b = TransactionBuilder::default();
            for l in locks {
                b = b.input(plain_cell(ctx, l, CAP));
            }
            b.output(plain_output(&recipient, 300 * CKB))
                .output_data(Bytes::new().pack())
                .output(plain_output(&holder, 100 * CKB))
                .output_data(Bytes::new().pack())
                .build()
        };
        let both = tx(&mut ctx, &[&one, &other]);
        let alone = tx(&mut ctx, &[&other]);
        if build == Fixed {
            refused(&verify(&mut ctx, both), 4, "01' fixed: one output releases a batch under two code hashes");
        } else {
            passed(&verify(&mut ctx, both), "01' vulnerable: one output releases a batch under two code hashes");
        }
        passed(&verify(&mut ctx, alone), "01' control: the cell named by data hash, alone");
    }
}

#[test]
fn list_lock_one_code_two_code_hashes() {
    // A pin: two pools of one list under the two code hashes, and one payment to Alice. Each
    // pool wants output 0 for itself, so position refuses what a count would have missed.
    for build in [Vulnerable, Fixed] {
        let mut ctx = Context::default();
        let code = ctx.deploy_cell(load(build, "list-lock"));
        let alice = wallet(&mut ctx, "alice");
        let bob = wallet(&mut ctx, "bob");
        let mallory = wallet(&mut ctx, "mallory");
        let (first, second) = (list_leaf(0, &alice, 100 * CKB), list_leaf(1, &bob, 200 * CKB));
        let root = list_hash(b"pitfall-18-pair", &[&first, &second]);
        let one = ctx.build_script(&code, Bytes::from(root.to_vec())).expect("lock");
        let other = by_data(&mut ctx, &code, Bytes::from(root.to_vec()));
        let mut claim = alice.calc_script_hash().as_bytes().to_vec();
        claim.extend_from_slice(&(100 * CKB).to_le_bytes());
        claim.push(0);
        claim.extend_from_slice(&second);
        let witness = WitnessArgs::new_builder().lock(bytes_opt(&claim)).build().as_bytes();
        let index = |i: u64| Bytes::from(i.to_le_bytes().to_vec());
        let pool = |ctx: &mut Context, lock: &Script| {
            let op = ctx.create_cell(plain_output(lock, CAP), index(0));
            CellInput::new_builder().previous_output(op).build()
        };
        let both = TransactionBuilder::default()
            .input(pool(&mut ctx, &one))
            .input(pool(&mut ctx, &other))
            .output(plain_output(&one, CAP - 100 * CKB))
            .output_data(index(1).pack())
            .output(plain_output(&alice, 100 * CKB))
            .output_data(Bytes::new().pack())
            .output(plain_output(&other, CAP - 100 * CKB))
            .output_data(index(1).pack())
            .output(plain_output(&mallory, 100 * CKB))
            .output_data(Bytes::new().pack())
            .witness(witness.pack())
            .witness(witness.pack())
            .build();
        refused(&verify(&mut ctx, both), 4, "18: two pools under two code hashes, Alice paid once");
        let alone = TransactionBuilder::default()
            .input(pool(&mut ctx, &other))
            .output(plain_output(&other, CAP - 100 * CKB))
            .output_data(index(1).pack())
            .output(plain_output(&alice, 100 * CKB))
            .output_data(Bytes::new().pack())
            .witness(witness.pack())
            .build();
        passed(&verify(&mut ctx, alone), "18 control: the pool named by data hash, alone");
    }
}

#[test]
fn receipt_vault_one_code_two_code_hashes() {
    // A pin: two vaults of one issuer under the two code hashes, and one receipt for 900 CKB.
    // Each vault wants output 0 for itself.
    for build in [Vulnerable, Fixed] {
        let mut ctx = Context::default();
        let code = ctx.deploy_cell(load(build, "receipt-vault"));
        let issuer = wallet(&mut ctx, "receipt-issuer");
        let alice = wallet(&mut ctx, "alice");
        let issuer_hash = issuer.calc_script_hash();
        let one = ctx.build_script(&code, issuer_hash.as_bytes()).expect("lock");
        let other = by_data(&mut ctx, &code, issuer_hash.as_bytes());
        let mut data = issuer_hash.as_bytes().to_vec();
        data.extend_from_slice(&(900 * CKB).to_le_bytes());
        let receipt = |ctx: &mut Context| {
            let op = ctx.create_cell(
                CellOutput::new_builder().capacity((100 * CKB).pack()).lock(alice.clone()).type_(Some(issuer.clone()).pack()).build(),
                Bytes::from(data.clone()),
            );
            CellInput::new_builder().previous_output(op).build()
        };
        let both = TransactionBuilder::default()
            .input(plain_cell(&mut ctx, &one, CAP))
            .input(plain_cell(&mut ctx, &other, CAP))
            .input(receipt(&mut ctx))
            .output(plain_output(&one, 100 * CKB))
            .output_data(Bytes::new().pack())
            .output(plain_output(&other, 100 * CKB))
            .output_data(Bytes::new().pack())
            .output(plain_output(&alice, 1_900 * CKB))
            .output_data(Bytes::new().pack())
            .build();
        refused(&verify(&mut ctx, both), 4, "22: one receipt opens two vaults under two code hashes");
        let alone = TransactionBuilder::default()
            .input(plain_cell(&mut ctx, &other, CAP))
            .input(receipt(&mut ctx))
            .output(plain_output(&other, 100 * CKB))
            .output_data(Bytes::new().pack())
            .output(plain_output(&alice, CAP))
            .output_data(Bytes::new().pack())
            .build();
        passed(&verify(&mut ctx, alone), "22 control: the vault named by data hash, alone");
    }
}

#[test]
fn frozen_type_one_code_two_code_hashes() {
    // A pin: two records of 64 bytes under the two code hashes, moved together. Each group
    // compares its own record, so a change in the second is refused as a change.
    for build in [Vulnerable, Fixed] {
        for change in [false, true] {
            let mut ctx = Context::default();
            let code = ctx.deploy_cell(load(build, "frozen-type"));
            let alice = wallet(&mut ctx, "alice");
            let one = ctx.build_script(&code, Bytes::new()).expect("type");
            let other = by_data(&mut ctx, &code, Bytes::new());
            let record: Vec<u8> = (0..64).collect();
            let mut b = TransactionBuilder::default();
            for (t, changed) in [(one, false), (other, change)] {
                let cell = CellOutput::new_builder().capacity(CAP.pack()).lock(alice.clone()).type_(Some(t).pack()).build();
                let op = ctx.create_cell(cell.clone(), Bytes::from(record.clone()));
                let mut after = record.clone();
                if changed {
                    after[63] ^= 1;
                }
                b = b.input(CellInput::new_builder().previous_output(op).build()).output(cell).output_data(Bytes::from(after).pack());
            }
            let res = verify(&mut ctx, b.build());
            if change {
                refused(&res, 2, "23: the record under the other code hash is changed");
            } else {
                passed(&res, "23 control: two records under two code hashes, unchanged");
            }
        }
    }
}

#[test]
fn owned_type_one_code_two_code_hashes() {
    // A pin: two cells of Alice under the two code hashes, both bumped by a stranger. Each
    // group judges its own cell, so the second cannot shrink behind the first.
    for shrink in [false, true] {
        let mut ctx = Context::default();
        let code = ctx.deploy_cell(load(Fixed, "owned-type"));
        let cell_lock = wallet(&mut ctx, "the-cell-lock");
        let alice = wallet(&mut ctx, "alice");
        let mallory = wallet(&mut ctx, "mallory");
        let one = ctx.build_script(&code, Bytes::new()).expect("type");
        let other = by_data(&mut ctx, &code, Bytes::new());
        let mut b = TransactionBuilder::default();
        let mut kept = 0;
        for (t, cap_out) in [(one, 200 * CKB), (other, if shrink { 100 * CKB } else { 200 * CKB })] {
            let op = ctx.create_cell(
                CellOutput::new_builder().capacity((200 * CKB).pack()).lock(cell_lock.clone()).type_(Some(t.clone()).pack()).build(),
                owned_data(owner_prefix(&alice), 1),
            );
            b = b
                .input(CellInput::new_builder().previous_output(op).build())
                .output(CellOutput::new_builder().capacity(cap_out.pack()).lock(cell_lock.clone()).type_(Some(t).pack()).build())
                .output_data(owned_data(owner_prefix(&alice), 2).pack());
            kept += 200 * CKB - cap_out;
        }
        if kept > 0 {
            b = b.output(plain_output(&mallory, kept)).output_data(Bytes::new().pack());
        }
        let tx = b.witness(WitnessArgs::new_builder().input_type(bytes_opt(b"bump")).build().as_bytes().pack()).build();
        let res = verify(&mut ctx, tx);
        if shrink {
            refused(&res, 5, "07: the cell under the other code hash shrinks");
        } else {
            passed(&res, "07 control: two cells under two code hashes, bumped");
        }
    }
}

#[test]
fn delegate_vault_one_code_two_code_hashes() {
    // A pin: a vault named by type hash is topped up, and a plain cell under the vault lock of
    // the same id, named by data hash, is spent beside it. That lock looks for a vault type
    // under its own code hash, finds none, and stays shut. The fixed build refuses sooner:
    // the cell is not a vault.
    for build in [Vulnerable, Fixed] {
        let mut ctx = Context::default();
        let code = ctx.deploy_cell(load(build, "delegate-vault"));
        let role = |r: u8| {
            let mut a = vec![r];
            a.extend_from_slice(&[7u8; 32]);
            Bytes::from(a)
        };
        let vault_type = ctx.build_script(&code, role(0)).expect("vault type");
        let vault_lock = ctx.build_script(&code, role(1)).expect("vault lock");
        let other_lock = by_data(&mut ctx, &code, role(1));
        let stranger = wallet(&mut ctx, "stranger");
        let vault = |capacity: u64| CellOutput::new_builder().capacity(capacity.pack()).lock(vault_lock.clone()).type_(Some(vault_type.clone()).pack()).build();
        let vault_in = ctx.create_cell(vault(CAP), Bytes::new());
        let tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(vault_in).build())
            .input(plain_cell(&mut ctx, &stranger, CAP))
            .input(plain_cell(&mut ctx, &other_lock, 500 * CKB))
            .output(vault(CAP + CKB))
            .output_data(Bytes::new().pack())
            .output(plain_output(&stranger, CAP + 200 * CKB))
            .output_data(Bytes::new().pack())
            .build();
        let code = if build == Fixed { 7 } else { 4 };
        refused(&verify(&mut ctx, tx), code, "15: a plain cell under the vault lock's other code hash");
    }
}
