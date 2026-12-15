package version

import "testing"

func TestSame(t *testing.T) {
	cases := []struct {
		a, b Info
		same bool
	}{
		{Info{Commit: "9826a64"}, Info{Commit: "9826a6472d25"}, true}, // ldflags (7) vs VCS stamp (12)
		{Info{Commit: "9826a6472d25", Dirty: true}, Info{Commit: "9826a6472d25", Dirty: true}, true},
		{Info{Commit: "9826a6472d25"}, Info{Commit: "9826a6472d25", Dirty: true}, false},
		{Info{Commit: "9826a64"}, Info{Commit: "f3bd656"}, false},
		{Info{Commit: "none"}, Info{Commit: "none"}, false}, // unknown is never "the same"
		{Info{Commit: "98"}, Info{Commit: "98"}, false},     // too short to mean anything
	}
	for _, tc := range cases {
		if got := tc.a.Same(tc.b); got != tc.same || tc.b.Same(tc.a) != tc.same {
			t.Errorf("%+v vs %+v: got %v, want %v (both ways)", tc.a, tc.b, got, tc.same)
		}
	}
}

func TestIDAndKnown(t *testing.T) {
	if (Info{Commit: "none"}).Known() || (Info{Commit: "none"}).ID() != "unknown" {
		t.Error("an unstamped build is unknown")
	}
	if id := (Info{Commit: "abc1234", Dirty: true}).ID(); id != "abc1234-dirty" {
		t.Errorf("ID %q", id)
	}
}
