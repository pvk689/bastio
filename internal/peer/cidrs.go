package peer

import (
	"math/big"
	"net"
	"sort"
)

// SplitDestinations is the exported form of splitDestinations. Destination
// lists coming from policy and from gateway registration must be partitioned
// by address family before they are compared: an IPv4 CIDR can never cover an
// IPv6 destination (or the other way around).
func SplitDestinations(destinations []string) (v4, v6 []string, err error) {
	return splitDestinations(destinations)
}

// cidrRange is the inclusive address interval of one CIDR, in integer form so
// two networks of the same family can be compared without float math.
type cidrRange struct {
	lo, hi *big.Int
	bits   int // 32 for IPv4, 128 for IPv6
}

func parseCIDRRange(cidr string) (cidrRange, error) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return cidrRange{}, err
	}
	ones, bits := network.Mask.Size()
	if bits != 32 && bits != 128 {
		return cidrRange{}, &net.ParseError{Type: "CIDR mask", Text: cidr}
	}
	address := network.IP
	if bits == 32 {
		address = address.To4()
	} else {
		address = address.To16()
	}
	if address == nil {
		return cidrRange{}, &net.ParseError{Type: "CIDR address", Text: cidr}
	}
	lo := new(big.Int).SetBytes(address)
	size := new(big.Int).Lsh(big.NewInt(1), uint(bits-ones))
	hi := new(big.Int).Add(lo, new(big.Int).Sub(size, big.NewInt(1)))
	return cidrRange{lo: lo, hi: hi, bits: bits}, nil
}

// rangeCIDRs converts an inclusive interval back into the smallest set of
// aligned CIDRs that covers it exactly. Both operands of intersection and
// subtraction are CIDR boundaries, so the result is always a whole number of
// CIDRs (no address is approximated away).
func rangeCIDRs(lo, hi *big.Int, bits int) []string {
	var out []string
	one := big.NewInt(1)
	cur := new(big.Int).Set(lo)
	for cur.Cmp(hi) <= 0 {
		trailing := 0
		for trailing < bits && cur.Bit(trailing) == 0 {
			trailing++
		}
		prefix := bits - trailing
		size := new(big.Int).Lsh(one, uint(trailing))
		remaining := new(big.Int).Sub(hi, cur)
		remaining.Add(remaining, one)
		for size.Cmp(remaining) > 0 && prefix < bits {
			prefix++
			size.Rsh(size, 1)
		}
		buf := make([]byte, bits/8)
		b := cur.Bytes()
		copy(buf[len(buf)-len(b):], b)
		out = append(out, (&net.IPNet{
			IP: net.IP(buf), Mask: net.CIDRMask(prefix, bits),
		}).String())
		cur.Add(cur, size)
	}
	return out
}

func maxBig(a, b *big.Int) *big.Int {
	if a.Cmp(b) >= 0 {
		return new(big.Int).Set(a)
	}
	return new(big.Int).Set(b)
}

func minBig(a, b *big.Int) *big.Int {
	if a.Cmp(b) <= 0 {
		return new(big.Int).Set(a)
	}
	return new(big.Int).Set(b)
}

// IntersectCIDRs returns the parts of allow that are also contained in cover.
// Partial overlaps are clipped to a valid CIDR, so a broad policy destination
// is not handed whole to a gateway that only declares a narrower network.
// Invalid CIDRs and mixed address families are ignored (inputs are validated
// at the API boundary).
func IntersectCIDRs(allow, cover []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, a := range allow {
		ar, err := parseCIDRRange(a)
		if err != nil {
			continue
		}
		for _, c := range cover {
			cr, err := parseCIDRRange(c)
			if err != nil || cr.bits != ar.bits {
				continue
			}
			lo, hi := maxBig(ar.lo, cr.lo), minBig(ar.hi, cr.hi)
			if lo.Cmp(hi) > 0 {
				continue
			}
			for _, cidr := range rangeCIDRs(lo, hi, ar.bits) {
				if !seen[cidr] {
					seen[cidr] = true
					out = append(out, cidr)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// SubtractCIDRs returns the parts of allow that are not contained in subtract.
// It is used both to decide which destinations fall back to the embedded
// gateway and to keep two gateways from claiming the same destination.
func SubtractCIDRs(allow, subtract []string) []string {
	var out []string
	seen := make(map[string]bool)
	one := big.NewInt(1)
	for _, a := range allow {
		ar, err := parseCIDRRange(a)
		if err != nil {
			continue
		}
		pieces := []cidrRange{ar}
		for _, s := range subtract {
			sr, err := parseCIDRRange(s)
			if err != nil || sr.bits != ar.bits {
				continue
			}
			var next []cidrRange
			for _, p := range pieces {
				lo, hi := maxBig(p.lo, sr.lo), minBig(p.hi, sr.hi)
				if lo.Cmp(hi) > 0 {
					next = append(next, p)
					continue
				}
				if p.lo.Cmp(lo) < 0 {
					next = append(next, cidrRange{lo: p.lo,
						hi: new(big.Int).Sub(lo, one), bits: p.bits})
				}
				if hi.Cmp(p.hi) < 0 {
					next = append(next, cidrRange{lo: new(big.Int).Add(hi, one),
						hi: p.hi, bits: p.bits})
				}
			}
			pieces = next
		}
		for _, p := range pieces {
			for _, cidr := range rangeCIDRs(p.lo, p.hi, p.bits) {
				if !seen[cidr] {
					seen[cidr] = true
					out = append(out, cidr)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// CollapseCIDRs merges overlapping and adjacent CIDRs of each family into the
// smallest equivalent list. nftables interval sets reject overlapping
// elements, and one rule may legitimately list both 10.0.0.0/8 and 10.1.0.0/16.
// Invalid entries are ignored (inputs are validated at the API boundary).
func CollapseCIDRs(cidrs []string) []string {
	byBits := map[int][]cidrRange{}
	for _, c := range cidrs {
		r, err := parseCIDRRange(c)
		if err != nil {
			continue
		}
		byBits[r.bits] = append(byBits[r.bits], r)
	}
	one := big.NewInt(1)
	var out []string
	for _, bits := range []int{32, 128} {
		ranges := byBits[bits]
		sort.Slice(ranges, func(i, j int) bool { return ranges[i].lo.Cmp(ranges[j].lo) < 0 })
		var merged []cidrRange
		for _, r := range ranges {
			if n := len(merged); n > 0 {
				last := &merged[n-1]
				if r.lo.Cmp(new(big.Int).Add(last.hi, one)) <= 0 {
					if r.hi.Cmp(last.hi) > 0 {
						last.hi = r.hi
					}
					continue
				}
			}
			merged = append(merged, r)
		}
		for _, r := range merged {
			out = append(out, rangeCIDRs(r.lo, r.hi, r.bits)...)
		}
	}
	return out
}
