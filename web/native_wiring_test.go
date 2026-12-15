package web

import (
	"testing"

	"github.com/303528084/cf-ddns-sidecar/config"
	"github.com/303528084/cf-ddns-sidecar/engine"
)

func TestNativeBandwidthTop(t *testing.T) {
	cases := map[int]int{1: 5, 5: 5, 6: 6, 8: 8, 30: 8}
	for in, want := range cases {
		if got := nativeBandwidthTop(in); got != want {
			t.Fatalf("nativeBandwidthTop(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestWarmNodesForV4FiltersBySource(t *testing.T) {
	cfg := config.Config{}
	cfg.Speed.SourceMode = config.SourceCustom
	cfg.LastIPs = []string{"1.2.3.4", "5.6.7.8"}
	extra := extraSources{cidrs: []string{"1.2.3.0/24"}}
	got := warmNodesForV4(cfg, extra)
	if len(got) != 1 || got[0] != "1.2.3.4:443#US" {
		t.Fatalf("自定义来源只应保留段内 IP: %v", got)
	}

	cfg.Speed.SourceMode = config.SourceBuiltin
	got = warmNodesForV4(cfg, extra)
	if len(got) != 2 {
		t.Fatalf("内置来源应保留全部上一轮 IP: %v", got)
	}
}

func TestExtraContainsIP(t *testing.T) {
	extra := extraSources{
		cidrs: []string{"10.0.0.0/8"},
		ips:   []string{"1.2.3.4"},
		nodes: []string{"[2606:4700::1]:2053#US"},
	}
	cases := map[string]bool{
		"10.1.2.3":     true,
		"1.2.3.4":      true,
		"2606:4700::1": true,
		"8.8.8.8":      false,
	}
	for ip, want := range cases {
		if got := extraContainsIP(extra, ip); got != want {
			t.Fatalf("extraContainsIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestColosFromResult(t *testing.T) {
	res := &engine.Result{Nodes: []engine.Node{
		{IP: "1.1.1.1", Colo: "NRT"},
		{IP: "2.2.2.2"},
	}}
	got := colosFromResult(res)
	if len(got) != 1 || got["1.1.1.1"] != "NRT" {
		t.Fatalf("只应带回有 colo 的节点: %v", got)
	}
	if colosFromResult(nil) != nil {
		t.Fatal("nil 结果应返回 nil")
	}
}
