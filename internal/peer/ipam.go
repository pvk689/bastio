package peer

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// leaseKeyPrefix is the Redis key namespace for IP leases; the value of each
// key is the owner (session ID) of the lease.
const leaseKeyPrefix = "iplease:"

// maxIPAMScan bounds the work done when a subnet contains a very large number
// of addresses (e.g. an IPv6 /64). In practice a lease is found almost
// immediately; the limit only guards against a pathological pool.
const maxIPAMScan = 1 << 16

// leaseBatchLua claims the first free address in a batch with a single Redis
// round-trip. Previously Lease issued one SETNX per occupied address, so a
// /24 with 200 active clients spent 201 RTTs on a single connect.
const leaseBatchLua = `
for i, key in ipairs(KEYS) do
  if redis.call('SET', key, ARGV[1], 'NX', 'EX', ARGV[2]) then
    return {i, key}
  end
end
return {0, ''}
`

// leaseBatchSize bounds the number of keys sent in one EVAL. A /24 pool fits
// in a single round-trip; larger pools fall back to a few sequential batches.
const leaseBatchSize = 256

// IPAM leases and releases tunnel addresses. The lease owner is the session
// ID. Every release in the control plane goes through ReleaseOwned: a plain
// DEL would let a stale cleanup (a second replica, a retried request) free an
// address that has meanwhile been leased to somebody else.
type IPAM interface {
	Lease(ctx context.Context, owner string) (net.IP, error)
	// Release deletes the lease unconditionally (kept for tests and tooling).
	Release(ctx context.Context, ip net.IP) error
	// ReleaseOwned deletes the lease only while it is still held by owner.
	ReleaseOwned(ctx context.Context, ip net.IP, owner string) error
	// Ensure creates the lease for owner when it is missing (lost Redis data,
	// eviction) or refreshes its TTL when owner still holds it. It reports
	// false when somebody else holds the address.
	Ensure(ctx context.Context, ip net.IP, owner string, ttl time.Duration) (bool, error)
	// Reassign hands a lease held by from over to owner (compare-and-set),
	// used to repair a lease that was taken for the wrong session.
	Reassign(ctx context.Context, ip net.IP, from, to string, ttl time.Duration) error
}

// Compare-and-delete / compare-and-set scripts: the lease value is the owner.
const (
	releaseOwnedLua = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`
	ensureLeaseLua = `
local v = redis.call('GET', KEYS[1])
if not v then
  redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
  return 1
elseif v == ARGV[1] then
  redis.call('EXPIRE', KEYS[1], ARGV[2])
  return 1
end
return 0
`
	reassignLeaseLua = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
  return 1
end
return 0
`
)

// redisIPAM hands out addresses with atomic Redis SET NX EX operations, so
// concurrent lease requests never receive the same address. The TTL makes
// leases self-healing if a control-plane process dies.
type redisIPAM struct {
	rdb     *redis.Client
	network *net.IPNet
	ttl     time.Duration

	first    *big.Int
	last     *big.Int
	addrSize int
}

// NewRedisIPAM validates subnet and returns an IPAM backed by rdb. The first
// address of the subnet is used as gateway, the network and broadcast
// addresses are skipped, and every lease expires after ttl.
func NewRedisIPAM(rdb *redis.Client, subnet string, ttl time.Duration) (IPAM, error) {
	if rdb == nil {
		return nil, errors.New("peer: nil redis client")
	}
	_, network, err := net.ParseCIDR(subnet)
	if err != nil {
		return nil, fmt.Errorf("peer: invalid subnet %q: %w", subnet, err)
	}

	if ttl <= 0 {
		ttl = time.Hour
	}

	base := network.IP.To4()
	size := 4
	if base == nil {
		base = network.IP.To16()
		size = 16
	}
	if base == nil {
		return nil, fmt.Errorf("peer: unsupported subnet %q", subnet)
	}

	ones, bits := network.Mask.Size()
	hostBits := bits - ones
	start := new(big.Int).SetBytes(base)
	last := new(big.Int).SetBytes(base)
	hostCount := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
	last.Add(last, new(big.Int).Sub(hostCount, big.NewInt(1)))

	// Address 0 is the network address and address 1 is reserved for the
	// gateway; on IPv4 networks with more than one host bit the last address
	// is the broadcast address.
	start.Add(start, big.NewInt(1))
	if hostBits >= 2 {
		start.Add(start, big.NewInt(1))
		if size == 4 {
			last.Sub(last, big.NewInt(1))
		}
	}

	return &redisIPAM{
		rdb:      rdb,
		network:  network,
		ttl:      ttl,
		first:    start,
		last:     last,
		addrSize: size,
	}, nil
}

// Lease claims the first free address in the pool. Candidates are claimed
// inside one Lua script per batch, so concurrent leases never collide and a
// typical /24 needs exactly one Redis round-trip.
func (p *redisIPAM) Lease(ctx context.Context, owner string) (net.IP, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if owner == "" {
		return nil, errors.New("peer: lease owner is empty")
	}

	cur := new(big.Int).Set(p.first)
	one := big.NewInt(1)
	for scanned := 0; cur.Cmp(p.last) <= 0 && scanned < maxIPAMScan; {
		keys := make([]string, 0, leaseBatchSize)
		for len(keys) < leaseBatchSize && cur.Cmp(p.last) <= 0 && scanned < maxIPAMScan {
			keys = append(keys, leaseKeyPrefix+intToIP(cur, p.addrSize).String())
			cur.Add(cur, one)
			scanned++
		}
		result, err := p.rdb.Eval(ctx, leaseBatchLua, keys, owner, int(p.ttl.Seconds())).Result()
		if err != nil {
			return nil, fmt.Errorf("peer: lease batch: %w", err)
		}
		parts, ok := result.([]any)
		if !ok || len(parts) != 2 {
			return nil, fmt.Errorf("peer: unexpected lease result %v", result)
		}
		idx, ok := parts[0].(int64)
		if !ok {
			return nil, fmt.Errorf("peer: unexpected lease index %v", parts[0])
		}
		if idx > 0 && int(idx) <= len(keys) {
			key, ok := parts[1].(string)
			if !ok || !strings.HasPrefix(key, leaseKeyPrefix) {
				return nil, fmt.Errorf("peer: unexpected lease key %v", parts[1])
			}
			return net.ParseIP(strings.TrimPrefix(key, leaseKeyPrefix)), nil
		}
	}
	return nil, errors.New("peer: no free IP addresses in pool")
}

// Release deletes the lease key, making the address available again. It is
// idempotent: releasing an address that is not leased is not an error.
func (p *redisIPAM) Release(ctx context.Context, ip net.IP) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ip == nil {
		return errors.New("peer: cannot release a nil IP")
	}
	key := leaseKeyPrefix + ip.String()
	if err := p.rdb.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("peer: release %s: %w", ip, err)
	}
	return nil
}

// ReleaseOwned deletes the lease only if owner still holds it. It is
// idempotent and safe against double release from several replicas.
func (p *redisIPAM) ReleaseOwned(ctx context.Context, ip net.IP, owner string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ip == nil {
		return errors.New("peer: cannot release a nil IP")
	}
	if err := p.rdb.Eval(ctx, releaseOwnedLua, []string{leaseKeyPrefix + ip.String()}, owner).Err(); err != nil {
		return fmt.Errorf("peer: release %s: %w", ip, err)
	}
	return nil
}

// Ensure creates or refreshes the lease of ip for owner (see IPAM.Ensure).
func (p *redisIPAM) Ensure(ctx context.Context, ip net.IP, owner string, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if ip == nil || owner == "" {
		return false, errors.New("peer: ensure lease needs an IP and an owner")
	}
	secs := int(ttl.Seconds())
	if secs < 1 {
		secs = 1
	}
	res, err := p.rdb.Eval(ctx, ensureLeaseLua, []string{leaseKeyPrefix + ip.String()}, owner, secs).Int()
	if err != nil {
		return false, fmt.Errorf("peer: ensure lease %s: %w", ip, err)
	}
	return res == 1, nil
}

// Reassign changes the owner of a lease currently held by from.
func (p *redisIPAM) Reassign(ctx context.Context, ip net.IP, from, to string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ip == nil {
		return errors.New("peer: cannot reassign a nil IP")
	}
	secs := int(ttl.Seconds())
	if secs < 1 {
		secs = 1
	}
	if err := p.rdb.Eval(ctx, reassignLeaseLua, []string{leaseKeyPrefix + ip.String()}, from, to, secs).Err(); err != nil {
		return fmt.Errorf("peer: reassign %s: %w", ip, err)
	}
	return nil
}

func intToIP(n *big.Int, size int) net.IP {
	b := n.Bytes()
	out := make(net.IP, size)
	copy(out[size-len(b):], b)
	if size == net.IPv4len {
		return net.IP(out)
	}
	return out
}
