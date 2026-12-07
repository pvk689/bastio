package peer

import (
	"reflect"
	"testing"
)

func TestIntersectAndSubtractCIDRs(t *testing.T) {
	cases := []struct {
		name                     string
		allow, cover             []string
		wantInter, wantRemainder []string
	}{
		{
			name:          "disjoint",
			allow:         []string{"10.29.0.0/16", "10.57.0.0/16"},
			cover:         []string{"10.29.0.0/16"},
			wantInter:     []string{"10.29.0.0/16"},
			wantRemainder: []string{"10.57.0.0/16"},
		},
		{
			name:          "partial overlap is clipped",
			allow:         []string{"10.0.0.0/8"},
			cover:         []string{"10.64.0.0/10"},
			wantInter:     []string{"10.64.0.0/10"},
			wantRemainder: []string{"10.0.0.0/10", "10.128.0.0/9"},
		},
		{
			name:          "fully covered",
			allow:         []string{"10.29.0.0/16"},
			cover:         []string{"10.0.0.0/8"},
			wantInter:     []string{"10.29.0.0/16"},
			wantRemainder: []string{},
		},
		{
			name:          "families stay separate",
			allow:         []string{"10.29.0.0/16", "fd00:1234::/48"},
			cover:         []string{"fd00:1234::/48"},
			wantInter:     []string{"fd00:1234::/48"},
			wantRemainder: []string{"10.29.0.0/16"},
		},
		{
			name:          "subtraction splits a block",
			allow:         []string{"10.0.0.0/8"},
			cover:         []string{"10.128.0.0/9"},
			wantInter:     []string{"10.128.0.0/9"},
			wantRemainder: []string{"10.0.0.0/9"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotInter := IntersectCIDRs(tc.allow, tc.cover)
			if !reflect.DeepEqual(gotInter, tc.wantInter) {
				t.Fatalf("intersection = %v, want %v", gotInter, tc.wantInter)
			}
			gotRemainder := SubtractCIDRs(tc.allow, tc.cover)
			if len(gotRemainder) == 0 && len(tc.wantRemainder) == 0 {
				return
			}
			if !reflect.DeepEqual(gotRemainder, tc.wantRemainder) {
				t.Fatalf("remainder = %v, want %v", gotRemainder, tc.wantRemainder)
			}
		})
	}
}

func TestSplitDestinationsExported(t *testing.T) {
	v4, v6, err := SplitDestinations([]string{"10.29.0.0/16", "fd00:1234::/48", "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v4, []string{"10.29.0.0/16", "192.0.2.7/32"}) {
		t.Fatalf("v4 = %v", v4)
	}
	if !reflect.DeepEqual(v6, []string{"fd00:1234::/48"}) {
		t.Fatalf("v6 = %v", v6)
	}
}
