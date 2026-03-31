package audit

import (
	"encoding/json"
	"testing"
	"time"
)

func TestWriteAndList(t *testing.T) {
	db, err := New(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer db.Close()

	d := &Decision{
		ID:            "dec_test1",
		Timestamp:     time.Now().UTC(),
		ImageRef:      "ghcr.io/owner/app:main",
		ImageDigest:   "sha256:abc123",
		TargetEnv:     "production",
		Requester:     "github-actions",
		Approved:      true,
		DenyReasons:   nil,
		Evidence:      json.RawMessage(`{"signing_identity":"https://github.com/owner/repo/.github/workflows/build.yml@refs/heads/main"}`),
		PolicyVersion: "v1.0",
	}

	if err := db.Write(d); err != nil {
		t.Fatalf("Write: %v", err)
	}

	decisions, err := db.List(QueryOptions{Limit: 10})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(decisions) != 1 {
		t.Fatalf("expected 1 decision, got %d", len(decisions))
	}

	got := decisions[0]
	if got.ID != d.ID {
		t.Errorf("ID: expected %s, got %s", d.ID, got.ID)
	}
	if got.Approved != d.Approved {
		t.Errorf("Approved: expected %v, got %v", d.Approved, got.Approved)
	}
	if got.ImageRef != d.ImageRef {
		t.Errorf("ImageRef: expected %s, got %s", d.ImageRef, got.ImageRef)
	}
}

func TestFilterByApproved(t *testing.T) {
	db, err := New(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer db.Close()

	for i, approved := range []bool{true, false, true} {
		d := &Decision{
			ID:          "dec_" + string(rune('a'+i)),
			Timestamp:   time.Now().UTC(),
			ImageRef:    "ghcr.io/owner/app:v1",
			ImageDigest: "sha256:abc",
			TargetEnv:   "dev",
			Requester:   "test",
			Approved:    approved,
			Evidence:    json.RawMessage(`{}`),
		}
		if err := db.Write(d); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}

	trueBool := true
	approved, err := db.List(QueryOptions{Approved: &trueBool})
	if err != nil {
		t.Fatalf("List(approved=true): %v", err)
	}
	if len(approved) != 2 {
		t.Errorf("expected 2 approved, got %d", len(approved))
	}

	falseBool := false
	denied, err := db.List(QueryOptions{Approved: &falseBool})
	if err != nil {
		t.Fatalf("List(approved=false): %v", err)
	}
	if len(denied) != 1 {
		t.Errorf("expected 1 denied, got %d", len(denied))
	}
}

func TestStats(t *testing.T) {
	db, err := New(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer db.Close()

	for _, approved := range []bool{true, true, false} {
		d := &Decision{
			ID:          "dec_" + time.Now().Format("150405.000000000"),
			Timestamp:   time.Now().UTC(),
			ImageRef:    "ghcr.io/owner/app:v1",
			ImageDigest: "sha256:abc",
			TargetEnv:   "dev",
			Requester:   "test",
			Approved:    approved,
			Evidence:    json.RawMessage(`{}`),
		}
		db.Write(d)
	}

	stats, err := db.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats["total"].(int) != 3 {
		t.Errorf("expected total=3, got %v", stats["total"])
	}
	if stats["approved"].(int) != 2 {
		t.Errorf("expected approved=2, got %v", stats["approved"])
	}
	if stats["denied"].(int) != 1 {
		t.Errorf("expected denied=1, got %v", stats["denied"])
	}
}

func TestDenyReasonsPersisted(t *testing.T) {
	db, err := New(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer db.Close()

	d := &Decision{
		ID:          "dec_deny1",
		Timestamp:   time.Now().UTC(),
		ImageRef:    "ghcr.io/attacker/evil:latest",
		ImageDigest: "sha256:evil",
		TargetEnv:   "production",
		Requester:   "attacker",
		Approved:    false,
		DenyReasons: []string{"no valid cosign signature", "no SLSA provenance"},
		Evidence:    json.RawMessage(`{}`),
	}
	db.Write(d)

	decisions, _ := db.List(QueryOptions{})
	if len(decisions[0].DenyReasons) != 2 {
		t.Errorf("expected 2 deny reasons, got %d: %v", len(decisions[0].DenyReasons), decisions[0].DenyReasons)
	}
}
