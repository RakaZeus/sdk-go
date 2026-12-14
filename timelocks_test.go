package iceroot

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The node judges a time-locked transfer at the last slot of the round of the clock. With 53 slots
// to a round, the tip can raise the floor beyond the first slot of the next round.
func TestTimeLockWindowIsTheEndOfTheRound(t *testing.T) {
	const epoch, blockTime, seats = 1797012000, 8, 53
	at := func(slot uint64) int64 { return (epoch + int64(slot)*blockTime) * 1000 }
	for _, c := range []struct{ tip, clock, earliest uint64 }{
		{tip: 0, clock: 0, earliest: 53},   // the first round holds slots 0 to 52
		{tip: 10, clock: 10, earliest: 53}, // inside it
		{tip: 51, clock: 51, earliest: 53},
		// The node picks the round of the wall clock, then floors the slot it judges at to the
		// tip's plus 1: at the last slot of a round with the tip there, that is 53 and the
		// earliest unlock slot is 54, not the next round's end.
		{tip: 52, clock: 52, earliest: 54},
		{tip: 105, clock: 105, earliest: 107},
		{tip: 158, clock: 158, earliest: 160},
		{tip: 211, clock: 211, earliest: 213},
		{tip: 53, clock: 53, earliest: 106},
		{tip: 100, clock: 100, earliest: 106},
		{tip: 100, clock: 130, earliest: 159}, // a clock ahead of the tip: slots went by empty
		{tip: 130, clock: 100, earliest: 132}, // a clock behind the tip: the tip's slot plus 1 is judged
		// The review's rounds: four seats and 53 seats, both at the last slot of a round.
		{tip: 1006, clock: 1006, earliest: 1008},
	} {
		w, err := NewTimeLockWindow(epoch, blockTime, seats, at(c.tip), at(c.clock))
		if err != nil || w.EarliestUnlockSlot != c.earliest || w.SafeUnlockSlot != c.earliest+seats || w.TipSlot != c.tip {
			t.Fatalf("tip %d clock %d: %+v %v, want earliest %d", c.tip, c.clock, w, err, c.earliest)
		}
		if err := w.Check([]IDTimeLockEntry{{UnlockSlot: uint32(c.earliest)}}); err != nil {
			t.Fatalf("tip %d: earliest slot rejected: %v", c.tip, err)
		}
		if err := w.Check([]IDTimeLockEntry{{UnlockSlot: uint32(c.earliest - 1)}}); errorCode(err) != "BuildRefused" {
			t.Fatalf("tip %d: expected refusal one slot early, got %v", c.tip, err)
		}
	}
	// What the live devnet showed (53 seats): tip slot + 20 refused, tip slot + 60 accepted, for any
	// tip: the earliest slot is never more than a round and a slot past the tip.
	for tip := uint64(0); tip < 200; tip++ {
		w, _ := NewTimeLockWindow(epoch, blockTime, seats, at(tip), at(tip))
		if w.EarliestUnlockSlot <= tip+1 || w.EarliestUnlockSlot > tip+1+seats || (w.EarliestUnlockSlot%seats != 0 && w.EarliestUnlockSlot != tip+2) {
			t.Fatalf("tip %d: earliest %d", tip, w.EarliestUnlockSlot)
		}
		if tip+60 < w.EarliestUnlockSlot {
			t.Fatalf("tip %d: tip+60 would be refused (earliest %d)", tip, w.EarliestUnlockSlot)
		}
	}
	// Four seats, tip and clock both on the last slot of a round (slot 7): the node judges the
	// transfer at slot 8 (the tip's plus 1) and takes an entry that unlocks at slot 9.
	if w, err := NewTimeLockWindow(epoch, blockTime, 4, at(7), at(7)); err != nil || w.EarliestUnlockSlot != 9 || w.SafeUnlockSlot != 13 {
		t.Fatalf("four seats at slot 7: %+v %v", w, err)
	}
	if _, err := NewTimeLockWindow(epoch, 0, seats, 0, 0); errorCode(err) != "InvalidArgument" {
		t.Fatalf("a zero block time: %v", err)
	}
	// A tip before the epoch (a network not started) is slot 0.
	if w, _ := NewTimeLockWindow(epoch, blockTime, seats, 1000, 2000); w.TipSlot != 0 || w.EarliestUnlockSlot != 53 {
		t.Fatalf("%+v", w)
	}
}

func TestTimeLockWindowChecksAndChoosesSlots(t *testing.T) {
	const epoch, blockTime, seats = 1797012000, 8, 53
	now := time.Unix(epoch+100*blockTime+3, 0)
	w, err := NewTimeLockWindow(epoch, blockTime, seats, now.UnixMilli(), now.UnixMilli())
	if err != nil || w.TipSlot != 100 || w.ClockSlot != 101 || w.EarliestUnlockSlot != 106 {
		t.Fatalf("%+v %v", w, err)
	}
	if !w.SlotTime(106).Equal(time.Unix(epoch+106*blockTime, 0)) {
		t.Fatal("slot time")
	}
	// "Unlock in 1 minute" is slot 108 on this clock, which is too soon: the earliest comes back.
	if slot := w.UnlockSlotAt(now.Add(time.Minute), false); slot != 108 && slot != 106 {
		t.Fatalf("slot %d", slot)
	}
	if slot := w.UnlockSlotAt(now.Add(time.Minute), false); slot < w.EarliestUnlockSlot {
		t.Fatalf("slot %d is before the earliest", slot)
	}
	if slot := w.UnlockSlotAt(now.Add(time.Second), false); slot != 106 {
		t.Fatalf("a second away is slot %d, want the earliest 106", slot)
	}
	if slot := w.UnlockSlotAt(now.Add(time.Second), true); slot != 159 {
		t.Fatalf("the safe slot is %d, want 159", slot)
	}
	if slot := w.UnlockSlotAt(now.Add(time.Hour), false); w.SlotTime(slot).Before(now.Add(time.Hour)) || w.SlotTime(slot).After(now.Add(time.Hour+blockTime*time.Second)) {
		t.Fatalf("an hour away is slot %d at %s", slot, w.SlotTime(slot))
	}

	entries := []IDTimeLockEntry{{Address: "x", Amount: "1", UnlockSlot: 106}, {Address: "y", Amount: "1", UnlockSlot: 160}}
	if err = w.Check(entries); err != nil {
		t.Fatal(err)
	}
	entries[1].UnlockSlot = 105
	err = w.Check(entries)
	var refused *Error
	if !asError(err, &refused) || refused.Code != "BuildRefused" || !strings.Contains(string(refused.Details), "unlock-not-in-future") || !strings.Contains(refused.Message, "entry 1") || !strings.Contains(refused.Message, "106") {
		t.Fatalf("an entry in the current round: %v", err)
	}
}

// The window is read from the relay: the configuration gives the epoch, the block time and the
// seats, the status gives the tip.
func TestRelayTimeLockWindow(t *testing.T) {
	e := newTNEnv(t)
	ctx := t.Context()
	const epoch = 1797012000
	tip := time.Unix(epoch+60*8, 0)
	status := func(timestamp any) map[string]any {
		var answer map[string]any
		if err := json.Unmarshal(tnFile(t, "network-status.enforced.answer.json"), &answer); err != nil {
			t.Fatal(err)
		}
		answer["current_block_timestamp"] = timestamp
		answer["metadata"].(map[string]any)["chain_id"] = 17668
		answer["genesis_block_identifier"].(map[string]any)["hash"] = tnGenesis
		return answer
	}
	e.relay.set("/network/status", status(tip.UnixMilli()))
	w, err := e.idRelay.TimeLockWindow(ctx, e.transport, tip.Add(2*time.Second))
	if err != nil || w.TipSlot != 60 || w.RoundSlots != 53 || w.BlockTime != 8 || w.EarliestUnlockSlot != 106 {
		t.Fatalf("%+v %v", w, err)
	}
	// A node's answer without a timestamp is not guessed at.
	e.relay.set("/network/status", status(0))
	if _, err = e.idRelay.TimeLockWindow(ctx, e.transport, tip); errorCode(err) != "BadResponse" {
		t.Fatalf("a status with no tip: %v", err)
	}
	// The window agrees with the builder: the earliest slot makes a draft, and the minimum check is separate.
	alice, bob := e.account("alice"), e.account("bob")
	e.relay.set("/network/status", status(tip.UnixMilli()))
	w, _ = e.idRelay.TimeLockWindow(ctx, e.transport, tip)
	entries := []IDTimeLockEntry{{Address: bob.Address, Amount: "1000000", UnlockSlot: uint32(w.EarliestUnlockSlot)}}
	if err = w.Check(entries); err != nil {
		t.Fatal(err)
	}
	draft := e.mustDraft(e.chain.DraftTimeLockTransfer(ctx, alice.Address, 5, strings.Repeat("a1", 32), entries, e.opts()))
	_ = draft.Release(ctx)
}
