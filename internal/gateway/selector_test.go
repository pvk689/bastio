package gateway

import (
	"context"
	"testing"
	"time"

	"github.com/pvk689/bastio/internal/store"
)

type fakeLister struct{ gateways []store.Gateway }

func (f *fakeLister) List(context.Context) ([]store.Gateway, error) { return f.gateways, nil }

func TestSelectPrefersRegionAndSkipsStale(t *testing.T) {
	now := time.Now()
	l := &fakeLister{gateways: []store.Gateway{
		{Name: "old", Region: "eu", Status: "online", LastSeen: now.Add(-10 * time.Minute)},
		{Name: "other", Region: "us", Status: "online", LastSeen: now},
		{Name: "eu1", Region: "eu", Status: "online", LastSeen: now},
		{Name: "eu2", Region: "eu", Status: "online", LastSeen: now},
	}}
	s := New(l, "eu", time.Minute)
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		g, err := s.Select(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if g == nil {
			t.Fatal("expected a healthy gateway")
		}
		if g.Region != "eu" {
			t.Fatalf("preferred region ignored: %s", g.Region)
		}
		seen[g.Name] = true
	}
	if !seen["eu1"] || !seen["eu2"] {
		t.Fatalf("round robin did not cover both gateways: %v", seen)
	}
}

func TestHealthyListsAllEligibleGateways(t *testing.T) {
	now := time.Now()
	l := &fakeLister{gateways: []store.Gateway{
		{Name: "stale", Status: "online", LastSeen: now.Add(-10 * time.Minute)},
		{Name: "offline", Status: "offline", LastSeen: now},
		{Name: "us", Region: "us", Status: "online", LastSeen: now},
		{Name: "eu1", Region: "eu", Status: "online", LastSeen: now},
		{Name: "eu2", Region: "eu", Status: "online", LastSeen: now},
	}}
	s := New(l, "eu", time.Minute)
	got, err := s.Healthy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range got {
		names = append(names, g.Name)
	}
	want := []string{"eu1", "eu2", "us"}
	for i := range want {
		if i >= len(names) || names[i] != want[i] {
			t.Fatalf("healthy gateways = %v, want %v", names, want)
		}
	}
	if len(names) != len(want) {
		t.Fatalf("healthy gateways = %v, want %v", names, want)
	}
}

func TestSelectNoHealthyGateway(t *testing.T) {
	s := New(&fakeLister{}, "", time.Minute)
	g, err := s.Select(context.Background())
	if err != nil || g != nil {
		t.Fatalf("expected nil gateway, got %+v err=%v", g, err)
	}
}
