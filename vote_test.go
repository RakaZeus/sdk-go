package iceroot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func votePtr[T any](v T) *T { return &v }

func makeVoteSnapshot(count int) VoteSnapshot {
	records := make([]VoteValidatorRecord, count)
	for i := range count {
		rank := uint32(i + 1)
		height := "1"
		seatedDays := uint32(30)
		selfFunded := uint16(0)
		op := fmt.Sprintf("Operator %d", i)
		host := fmt.Sprintf("Host %d", i)
		country := []string{"DE", "NL", "FR", "US", "JP"}[i%5]
		// Give nodea the highest payout so Maximum Rewards would otherwise prefer it.
		payout := "100"
		if i == 0 {
			payout = "500"
		}
		records[i] = VoteValidatorRecord{
			Name:               fmt.Sprintf("val%c%c", 'a'+i/26, 'a'+i%26),
			Address:            fmt.Sprintf("tice1validator%02d", i),
			Rank:               &rank,
			Seated:             true,
			Status:             "active",
			RegisteredHeight:   &height,
			SeatedDaysInWindow: &seatedDays,
			VoteWeight:         "1000000",
			Voters:             10,
			Production:         &VoteProduction{Forged: 1000, Assigned: 1000},
			Penalties:          &VotePenalties{JailedInWindow: false, EquivocationInWindow: false, Ever: false},
			Declarations:       &VoteDeclarations{Operator: &op, Hosting: &host, Country: &country, Complete: true},
			Payouts:            &VotePayouts{PerUnitWeight: payout, Intervals: 30},
			SelfFundedWeightBP: &selfFunded,
		}
	}
	return VoteSnapshot{
		Height:           "5000000",
		WindowDays:       30,
		Seats:            53,
		BlockTimeSeconds: 8,
		Source:           "indexer",
		Records:          records,
	}
}

func hasShortfall(shortfalls []VoteShortfall, kind string) bool {
	for _, s := range shortfalls {
		if s.Kind == kind {
			return true
		}
	}
	return false
}

func TestVoteOfflineExcludedAndFlagged(t *testing.T) {
	ctx := t.Context()
	s := testSDK(t)

	rules := VoteRules{
		MinEntries:          20,
		MaxEntries:          53,
		MaxEntryBasisPoints: 500,
		MaxBytes:            1280,
		Names:               "lowercase-letters",
		ValidatorsMayVote:   false,
	}
	modes := []string{"diversity", "reliability", "maximum-rewards", "support-newcomers"}

	baseSnap := makeVoteSnapshot(30)
	baseJSON, err := json.Marshal(baseSnap)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(baseJSON, []byte(`"voteOffline"`)) {
		t.Fatalf("nil VoteOffline must be omitted from JSON: %s", baseJSON)
	}

	// Explicit voteOffline: false writes the field and leaves draws identical to omitted voteOffline.
	onlineSnap := makeVoteSnapshot(30)
	onlineSnap.Records[0].VoteOffline = votePtr(false)
	onlineJSON, err := json.Marshal(onlineSnap)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(onlineJSON, []byte(`"voteOffline":false`)) {
		t.Fatalf("false VoteOffline must appear in JSON: %s", onlineJSON)
	}

	for _, mode := range modes {
		req, err := json.Marshal(VoteSelectRequest{
			Mode: mode, Account: "holder-baseline", Count: 20, Draw: 1, Rules: rules,
		})
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.Vote(ctx, "select", string(baseJSON), string(req), "")
		if err != nil {
			t.Fatalf("select base %s: %v", mode, err)
		}
		b, err := s.Vote(ctx, "select", string(onlineJSON), string(req), "")
		if err != nil {
			t.Fatalf("select online %s: %v", mode, err)
		}
		if !bytes.Equal(a, b) {
			t.Fatalf("mode %s: voteOffline=false changed draw:\nbase=%s\nonline=%s", mode, a, b)
		}
	}

	// Mark valaa offline (VoteOffline: true): it is drawn when online, never drawn when offline,
	// and gets shortfall "offline" in evaluate.
	offlineSnap := makeVoteSnapshot(30)
	offlineSnap.Records[0].VoteOffline = votePtr(true)
	offlineJSON, err := json.Marshal(offlineSnap)
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range modes {
		drawnOnline := 0
		for accountIdx := range 20 {
			req, err := json.Marshal(VoteSelectRequest{
				Mode: mode, Account: fmt.Sprintf("holder-%d", accountIdx), Count: 20, Draw: 1, Rules: rules,
			})
			if err != nil {
				t.Fatal(err)
			}
			rawOnline, err := s.Vote(ctx, "select", string(baseJSON), string(req), "")
			if err != nil {
				t.Fatalf("select base %s/%d: %v", mode, accountIdx, err)
			}
			var onlineSel VoteSelection
			if err := json.Unmarshal(rawOnline, &onlineSel); err != nil {
				t.Fatal(err)
			}
			for _, pick := range onlineSel.Entries {
				if pick.Validator == "valaa" {
					drawnOnline++
				}
			}

			rawSel, err := s.Vote(ctx, "select", string(offlineJSON), string(req), "")
			if err != nil {
				t.Fatalf("select offline %s/%d: %v", mode, accountIdx, err)
			}
			var sel VoteSelection
			if err := json.Unmarshal(rawSel, &sel); err != nil {
				t.Fatal(err)
			}
			for _, pick := range sel.Entries {
				if pick.Validator == "valaa" {
					t.Fatalf("mode %s drew offline validator valaa for account %d", mode, accountIdx)
				}
			}
		}
		if drawnOnline == 0 {
			t.Fatalf("mode %s never drew valaa while online; control check did not fire", mode)
		}

		rawEval, err := s.Vote(ctx, "evaluate", string(offlineJSON), mode, "")
		if err != nil {
			t.Fatalf("evaluate %s: %v", mode, err)
		}
		var candidates []VoteCandidate
		if err := json.Unmarshal(rawEval, &candidates); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, c := range candidates {
			if c.Validator != "valaa" {
				continue
			}
			found = true
			if c.Eligible || !hasShortfall(c.Shortfalls, VoteShortfallOffline) {
				t.Fatalf("evaluate %s valaa: eligible=%v shortfalls=%+v", mode, c.Eligible, c.Shortfalls)
			}
		}
		if !found {
			t.Fatalf("evaluate %s did not list valaa", mode)
		}
	}

	// Checking an earlier selection (including a holder pick) against the offline snapshot flags "offline".
	priorSelection, err := json.Marshal(map[string]any{
		"mode": "maximum-rewards",
		"entries": []map[string]any{
			{"validator": "valaa", "basisPoints": 500, "source": "mode", "step": 1},
			{"validator": "valab", "basisPoints": 500, "source": "holder", "step": 0},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	offlineSnap.Records[1].VoteOffline = votePtr(true)
	bothOfflineJSON, err := json.Marshal(offlineSnap)
	if err != nil {
		t.Fatal(err)
	}
	rawCheck, err := s.Vote(ctx, "check", string(priorSelection), string(bothOfflineJSON), "")
	if err != nil {
		t.Fatalf("check offline: %v", err)
	}
	var findings []VoteFinding
	if err := json.Unmarshal(rawCheck, &findings); err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings: %+v", findings)
	}
	for _, f := range findings {
		if f.StillMeets || !hasShortfall(f.Shortfalls, VoteShortfallOffline) || f.Why == "" {
			t.Fatalf("check %s: stillMeets=%v shortfalls=%+v why=%q", f.Validator, f.StillMeets, f.Shortfalls, f.Why)
		}
	}

	// Resignation takes precedence over VoteOffline.
	resignedSnap := makeVoteSnapshot(30)
	resignedSnap.Records[0].Status = "resigned-temporary"
	resignedSnap.Records[0].Seated = false
	resignedSnap.Records[0].Rank = nil
	resignedSnap.Records[0].VoteOffline = votePtr(true)
	resignedJSON, err := json.Marshal(resignedSnap)
	if err != nil {
		t.Fatal(err)
	}
	rawEval, err := s.Vote(ctx, "evaluate", string(resignedJSON), "diversity", "")
	if err != nil {
		t.Fatalf("evaluate resigned+offline: %v", err)
	}
	var resignedCandidates []VoteCandidate
	if err := json.Unmarshal(rawEval, &resignedCandidates); err != nil {
		t.Fatal(err)
	}
	for _, c := range resignedCandidates {
		if c.Validator == "valaa" {
			if c.Eligible || !hasShortfall(c.Shortfalls, "resigned") || hasShortfall(c.Shortfalls, VoteShortfallOffline) {
				t.Fatalf("resigned+offline shortfalls: %+v", c.Shortfalls)
			}
		}
	}

	// Offline validator address is still recognized as a validator (case-insensitively) and refused
	// by select with ValidatorCannotVote.
	valReq, err := json.Marshal(VoteSelectRequest{
		Mode: "diversity", Account: strings.ToUpper(offlineSnap.Records[0].Address), Count: 20, Draw: 1, Rules: rules,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vote(ctx, "select", string(offlineJSON), string(valReq), ""); errorCode(err) != "ValidatorCannotVote" {
		t.Fatalf("select for uppercase offline validator address: got %v, want ValidatorCannotVote", err)
	}

	// Non-boolean voteOffline is refused with InvalidArgument.
	badOffline := bytes.Replace(offlineJSON, []byte(`"voteOffline":true`), []byte(`"voteOffline":"yes"`), 1)
	if _, err := s.Vote(ctx, "validateSnapshot", string(badOffline), "", ""); errorCode(err) != "InvalidArgument" {
		t.Fatalf("non-boolean voteOffline: got %v, want InvalidArgument", err)
	}
}

// The operation "voter" answers with one word, which is no JSON in the core and must reach the caller.
func TestVoteVoterAnswersWithItsWord(t *testing.T) {
	ctx, sdk := t.Context(), testSDK(t)
	snapshot := makeVoteSnapshot(20)
	text, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]string{snapshot.Records[0].Address: `"validator"`, "somebody-else": `"ordinary"`} {
		answer, err := sdk.Vote(ctx, "voter", string(text), address, "")
		if err != nil || string(answer) != want {
			t.Fatalf("voter %s: %s, %v; want %s", address, answer, err, want)
		}
	}
}
