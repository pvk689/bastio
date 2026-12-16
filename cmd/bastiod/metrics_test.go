package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestMetricsDisabledByDefault(t *testing.T) {
	srv, ln, err := startMetricsServer("", http.NotFoundHandler())
	if err != nil || srv != nil || ln != nil {
		t.Fatalf("disabled metrics returned server=%v listener=%v err=%v", srv, ln, err)
	}
}

func TestMetricsPortOccupied(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	if srv, ln, err := startMetricsServer(occupied.Addr().String(), http.NotFoundHandler()); err == nil {
		if ln != nil {
			_ = ln.Close()
		}
		if srv != nil {
			t.Fatal("got server for occupied metrics port")
		}
		t.Fatal("occupied metrics port unexpectedly bound")
	}
}

func TestMetricsServeAndShutdown(t *testing.T) {
	srv, ln, err := startMetricsServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "metrics-ok")
	}))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	client := &http.Client{Timeout: time.Second}
	var resp *http.Response
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		resp, err = client.Get("http://" + ln.Addr().String() + "/metrics")
		if err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil || string(body) != "metrics-ok" {
		t.Fatalf("scrape body=%q read error=%v", body, readErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if err := <-done; err != http.ErrServerClosed {
		t.Fatalf("Serve returned %v, want http.ErrServerClosed", err)
	}
}
