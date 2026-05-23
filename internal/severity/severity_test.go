package severity

import "testing"

func TestExitCode(t *testing.T) {
	cases := []struct {
		in   Level
		want int
	}{
		{None, 0},
		{"bogus", 0},
		{Info, 1},
		{Low, 1},
		{Medium, 2},
		{High, 3},
		{Critical, 4},
	}
	for _, c := range cases {
		if got := ExitCode(c.in); got != c.want {
			t.Errorf("ExitCode(%q) = %d; want %d", c.in, got, c.want)
		}
	}
}

func TestIsValid(t *testing.T) {
	for _, l := range All {
		if !IsValid(l) {
			t.Errorf("IsValid(%q) = false; want true", l)
		}
	}
	if IsValid("gigantic") {
		t.Errorf("IsValid(gigantic) = true; want false")
	}
	if IsValid(None) {
		t.Errorf("IsValid(None) = true; want false")
	}
}

func TestMax(t *testing.T) {
	cases := []struct {
		name string
		in   []Level
		want Level
	}{
		{"empty", nil, None},
		{"all invalid", []Level{"bogus", "nope"}, None},
		{"picks highest", []Level{Low, High, Critical, Medium}, Critical},
		{"filters invalid", []Level{High, "bogus"}, High},
		{"single info", []Level{Info}, Info},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Max(c.in); got != c.want {
				t.Errorf("Max = %q; want %q", got, c.want)
			}
		})
	}
}

func TestRankOrdering(t *testing.T) {
	if Rank(Critical) <= Rank(High) {
		t.Error("Critical should outrank High")
	}
	if Rank("bogus") != -1 {
		t.Error("invalid level should rank -1")
	}
}
