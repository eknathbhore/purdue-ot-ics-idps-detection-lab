package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParsersAndBidirectionalCorrelation(t *testing.T) {
	alert, err := parseSuricata([]byte(`{"timestamp":"2026-10-20T06:00:00.000Z","event_type":"alert","src_ip":"192.168.20.20","src_port":45678,"dest_ip":"192.168.10.10","dest_port":502,"proto":"TCP","alert":{"signature":"test"}}`))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := parseZeek([]byte(`{"ts":1792476005.0,"uid":"C123","id.orig_h":"192.168.10.10","id.orig_p":502,"id.resp_h":"192.168.20.20","id.resp_p":45678,"proto":"tcp","service":"modbus"}`))
	if err != nil {
		t.Fatal(err)
	}
	if alert.Key != conn.Key {
		t.Fatalf("reverse-direction tuples did not normalize equally: %q != %q", alert.Key, conn.Key)
	}

	var output bytes.Buffer
	c := &correlator{
		window:  10 * time.Second,
		output:  &output,
		alerts:  make(map[string][]Event),
		conns:   make(map[string][]Event),
		matched: make(map[string]time.Time),
	}
	if err := c.add("suricata", alert); err != nil {
		t.Fatal(err)
	}
	if err := c.add("zeek", conn); err != nil {
		t.Fatal(err)
	}
	if c.emitted != 1 {
		t.Fatalf("expected one correlation; got %d", c.emitted)
	}
	var record Correlation
	if err := json.Unmarshal(bytes.TrimSpace(output.Bytes()), &record); err != nil {
		t.Fatal(err)
	}
	if record.EventType != "suricata_zeek_correlation" || record.Rule != "bidirectional_5tuple" {
		t.Fatalf("unexpected correlation record: %+v", record)
	}
}

func TestParseSuricataIgnoresNonAlert(t *testing.T) {
	_, err := parseSuricata([]byte(`{"event_type":"flow"}`))
	if err != errIgnoredEvent {
		t.Fatalf("expected ignored event, got %v", err)
	}
}

func TestParseSuricataTimestampWithoutTimezoneColon(t *testing.T) {
	event, err := parseSuricata([]byte(`{"timestamp":"2026-11-04T15:47:42.455670+0000","event_type":"alert","src_ip":"192.168.20.20","src_port":40724,"dest_ip":"192.168.10.10","dest_port":502,"proto":"TCP"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := event.Timestamp.Format(time.RFC3339Nano), "2026-11-04T15:47:42.45567Z"; got != want {
		t.Fatalf("unexpected normalized timestamp: got %q, want %q", got, want)
	}
}

func TestNoCorrelationOutsideWindow(t *testing.T) {
	alert, err := parseSuricata([]byte(`{"timestamp":"2026-10-20T06:00:00Z","event_type":"alert","src_ip":"192.0.2.1","src_port":1000,"dest_ip":"192.0.2.2","dest_port":502,"proto":"tcp"}`))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := parseZeek([]byte(`{"ts":1792476011,"id.orig_h":"192.0.2.1","id.orig_p":1000,"id.resp_h":"192.0.2.2","id.resp_p":502,"proto":"tcp"}`))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	c := &correlator{
		window:  10 * time.Second,
		output:  &output,
		alerts:  make(map[string][]Event),
		conns:   make(map[string][]Event),
		matched: make(map[string]time.Time),
	}
	if err := c.add("suricata", alert); err != nil {
		t.Fatal(err)
	}
	if err := c.add("zeek", conn); err != nil {
		t.Fatal(err)
	}
	if c.emitted != 0 || strings.TrimSpace(output.String()) != "" {
		t.Fatal("events outside the correlation window should not be emitted")
	}
}
