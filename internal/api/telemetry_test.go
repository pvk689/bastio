package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/pvk689/bastio/internal/store"
	"github.com/redis/go-redis/v9"
)

func TestGatewayTelemetryValidatesOwnershipAndStoresTTL(t *testing.T) {
	ps := newMemStore()
	ps.activePeers = []store.ActivePeer{{ID: "11111111-1111-4111-8111-111111111111", GatewayID: "gw-1", IP: "10.43.0.2/32", SessionID: "s", UserID: "u", PublicKey: "pk"}}
	gs := newFakeGatewayStore()
	gs.gateways["gateway-secret"] = store.Gateway{ID: "gw-1", Name: "g", Subnet: "10.43.0.0/24"}
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, rdb)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	body := `{"v":1,"peers":[{"peer_id":"11111111-1111-4111-8111-111111111111","rx_bytes":4,"tx_bytes":9}]}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/gateway/telemetry", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer gateway-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	badAuth, _ := http.NewRequest(http.MethodPost, ts.URL+"/gateway/telemetry", strings.NewReader(body))
	badAuth.Header.Set("Authorization", "Bearer nope")
	badResp, err := http.DefaultClient.Do(badAuth)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token status=%d", badResp.StatusCode)
	}
	key := "bastio:telemetry:gw-1:11111111-1111-4111-8111-111111111111"
	var got store.PeerTelemetry
	value, err := mr.Get(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(value), &got); err != nil {
		t.Fatal(err)
	}
	if got.RXBytes != 4 || got.TXBytes != 9 || mr.TTL(key) > 90*time.Second {
		t.Fatalf("snapshot=%+v ttl=%v", got, mr.TTL(key))
	}
	if ttl := mr.TTL(key); ttl <= 0 {
		t.Fatalf("snapshot TTL=%v", ttl)
	}
	mr.FastForward(91 * time.Second)
	if mr.Exists(key) {
		t.Fatal("snapshot survived beyond the 90-second TTL")
	}
	bad := strings.Replace(body, `"rx_bytes":4`, `"rx_bytes":-1`, 1)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/gateway/telemetry", strings.NewReader(bad))
	req.Header.Set("Authorization", "Bearer gateway-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative counter status=%d", resp.StatusCode)
	}
	wrongOwner := strings.Replace(body, `"peer_id":"11111111-1111-4111-8111-111111111111"`, `"peer_id":"22222222-2222-4222-8222-222222222222"`, 1)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/gateway/telemetry", strings.NewReader(wrongOwner))
	req.Header.Set("Authorization", "Bearer gateway-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unowned ID should be ignored, status=%d", resp.StatusCode)
	}
	tooMany := `{"v":1,"peers":[` + strings.TrimSuffix(strings.Repeat(`{"peer_id":"11111111-1111-4111-8111-111111111111","rx_bytes":0,"tx_bytes":0},`, 257), ",") + `]}`
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/gateway/telemetry", strings.NewReader(tooMany))
	req.Header.Set("Authorization", "Bearer gateway-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("257 samples status=%d", resp.StatusCode)
	}
}

func TestOtherGatewayCannotStorePeerTelemetry(t *testing.T) {
	ps := newMemStore()
	const peerID = "11111111-1111-4111-8111-111111111111"
	ps.activePeers = []store.ActivePeer{{ID: peerID, GatewayID: "gw-owner", IP: "10.43.0.2/32", SessionID: "s", UserID: "u", PublicKey: "pk"}}
	gs := newFakeGatewayStore()
	gs.gateways["owner-token"] = store.Gateway{ID: "gw-owner", Name: "owner", Subnet: "10.43.0.0/24"}
	gs.gateways["other-token"] = store.Gateway{ID: "gw-other", Name: "other", Subnet: "10.44.0.0/24"}
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(gs, nil, rdb)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	body := `{"v":1,"peers":[{"peer_id":"` + peerID + `","rx_bytes":44,"tx_bytes":55}]}`
	for _, tc := range []struct{ token string }{{"owner-token"}, {"other-token"}} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/gateway/telemetry", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tc.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("token %q status=%d", tc.token, resp.StatusCode)
		}
	}
	if !mr.Exists("bastio:telemetry:gw-owner:" + peerID) {
		t.Fatal("owning gateway did not store sample")
	}
	if mr.Exists("bastio:telemetry:gw-other:" + peerID) {
		t.Fatal("other gateway stored sample for a peer it does not own")
	}
}

func TestAdminSessionsSurviveRedisTelemetryFailure(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: 0})
	defer rdb.Close()
	ps := newMemStore()
	sessions := []store.SessionRow{{ID: "s", Peers: []store.SessionPeerInfo{{ID: "p", GatewayID: "gw"}}}}
	s := New(testAdminConfig(), &fakeAuth{}, ps, &recordingIPAM{}, nil, nil, "pub")
	s.SetGateways(nil, nil, rdb)
	s.enrichSessionTelemetry(context.Background(), sessions)
	if len(sessions) != 1 || len(sessions[0].Peers) != 1 {
		t.Fatalf("Sessions changed after Redis failure: %+v", sessions)
	}
	if sessions[0].Peers[0].Telemetry != nil {
		t.Fatalf("unexpected telemetry after Redis failure: %+v", sessions[0].Peers[0].Telemetry)
	}
}
