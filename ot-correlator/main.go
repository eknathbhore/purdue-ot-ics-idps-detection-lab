package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type stringList []string

func (s *stringList) String() string {
	return strings.Join(*s, ",")
}

func (s *stringList) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("path cannot be empty")
	}
	*s = append(*s, value)
	return nil
}

type Flow struct {
	Protocol   string `json:"protocol"`
	SourceIP   string `json:"source_ip"`
	SourcePort uint16 `json:"source_port"`
	DestIP     string `json:"destination_ip"`
	DestPort   uint16 `json:"destination_port"`
}

type Event struct {
	Timestamp time.Time
	Flow      Flow
	Key       string
	Raw       json.RawMessage
	ID        string
}

type Correlation struct {
	Timestamp  time.Time       `json:"timestamp"`
	EventType  string          `json:"event_type"`
	Rule       string          `json:"correlation_rule"`
	WindowSecs int             `json:"window_seconds"`
	Flow       Flow            `json:"flow"`
	Suricata   json.RawMessage `json:"suricata"`
	Zeek       json.RawMessage `json:"zeek"`
}

type input struct {
	path      string
	kind      string
	tail      *fileTail
	lastError string
}

type fileTail struct {
	path        string
	offset      int64
	info        os.FileInfo
	pending     []byte
	initialized bool
}

type correlator struct {
	window  time.Duration
	output  io.Writer
	alerts  map[string][]Event
	conns   map[string][]Event
	matched map[string]time.Time
	maxSeen time.Time
	emitted uint64
}

func main() {
	var zeekPaths stringList
	var suricataPath string
	var outputPath string
	var window time.Duration
	var pollInterval time.Duration

	flag.StringVar(&suricataPath, "suricata", "/var/log/suricata/eve.json", "Suricata EVE JSON input path")
	flag.Var(&zeekPaths, "zeek", "Zeek JSON conn.log input path (repeat for multiple interfaces)")
	flag.StringVar(&outputPath, "output", "/var/log/ot-correlator/correlated.jsonl", "correlated JSONL output path")
	flag.DurationVar(&window, "window", 10*time.Second, "maximum timestamp difference between matching events")
	flag.DurationVar(&pollInterval, "poll", 500*time.Millisecond, "input file polling interval")
	flag.Parse()

	if len(zeekPaths) == 0 {
		log.Fatal("at least one --zeek path is required")
	}
	if window <= 0 || pollInterval <= 0 {
		log.Fatal("--window and --poll must be greater than zero")
	}

	if err := os.MkdirAll(filepath.Dir(outputPath), 0750); err != nil {
		log.Fatalf("create output directory: %v", err)
	}
	out, err := os.OpenFile(outputPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		log.Fatalf("open output %q: %v", outputPath, err)
	}
	defer out.Close()

	inputs := []input{{
		path: suricataPath,
		kind: "suricata",
		tail: &fileTail{path: suricataPath},
	}}
	for _, path := range zeekPaths {
		inputs = append(inputs, input{
			path: path,
			kind: "zeek",
			tail: &fileTail{path: path},
		})
	}

	c := &correlator{
		window:  window,
		output:  out,
		alerts:  make(map[string][]Event),
		conns:   make(map[string][]Event),
		matched: make(map[string]time.Time),
	}

	log.Printf("starting; Suricata=%s Zeek=%s output=%s window=%s", suricataPath, strings.Join(zeekPaths, ","), outputPath, window)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for range ticker.C {
		for i := range inputs {
			in := &inputs[i]
			err := in.tail.readNew(func(line []byte) {
				var event Event
				var parseErr error
				if in.kind == "suricata" {
					event, parseErr = parseSuricata(line)
				} else {
					event, parseErr = parseZeek(line)
				}
				if parseErr != nil {
					if !errors.Is(parseErr, errIgnoredEvent) {
						log.Printf("skip invalid %s record in %s: %v", in.kind, in.path, parseErr)
					}
					return
				}
				if err := c.add(in.kind, event); err != nil {
					log.Printf("write correlation: %v", err)
				}
			})
			if err != nil {
				message := err.Error()
				if message != in.lastError {
					log.Printf("read input %s: %v", in.path, err)
					in.lastError = message
				}
			} else if in.lastError != "" {
				log.Printf("input is available again: %s", in.path)
				in.lastError = ""
			}
		}
	}
}

var errIgnoredEvent = errors.New("event is not a Suricata alert")

func parseSuricata(line []byte) (Event, error) {
	var record map[string]json.RawMessage
	if err := json.Unmarshal(line, &record); err != nil {
		return Event{}, err
	}

	var eventType string
	if err := json.Unmarshal(record["event_type"], &eventType); err != nil {
		return Event{}, errors.New("missing or invalid event_type")
	}
	if eventType != "alert" {
		return Event{}, errIgnoredEvent
	}

	ts, err := parseTimestamp(record["timestamp"])
	if err != nil {
		return Event{}, fmt.Errorf("timestamp: %w", err)
	}
	flow, err := parseFlow(record, "src_ip", "src_port", "dest_ip", "dest_port", "proto")
	if err != nil {
		return Event{}, err
	}
	return makeEvent(ts, flow, line), nil
}

func parseZeek(line []byte) (Event, error) {
	var record map[string]json.RawMessage
	if err := json.Unmarshal(line, &record); err != nil {
		return Event{}, err
	}

	ts, err := parseTimestamp(record["ts"])
	if err != nil {
		return Event{}, fmt.Errorf("timestamp: %w", err)
	}
	flow, err := parseFlow(record, "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto")
	if err != nil {
		return Event{}, err
	}
	return makeEvent(ts, flow, line), nil
}

func parseFlow(record map[string]json.RawMessage, srcIPField, srcPortField, dstIPField, dstPortField, protoField string) (Flow, error) {
	srcIP, err := stringValue(record[srcIPField])
	if err != nil {
		return Flow{}, fmt.Errorf("%s: %w", srcIPField, err)
	}
	dstIP, err := stringValue(record[dstIPField])
	if err != nil {
		return Flow{}, fmt.Errorf("%s: %w", dstIPField, err)
	}
	srcPort, err := portValue(record[srcPortField])
	if err != nil {
		return Flow{}, fmt.Errorf("%s: %w", srcPortField, err)
	}
	dstPort, err := portValue(record[dstPortField])
	if err != nil {
		return Flow{}, fmt.Errorf("%s: %w", dstPortField, err)
	}
	proto, err := stringValue(record[protoField])
	if err != nil {
		return Flow{}, fmt.Errorf("%s: %w", protoField, err)
	}

	srcIP, err = normalizeIP(srcIP)
	if err != nil {
		return Flow{}, fmt.Errorf("source IP: %w", err)
	}
	dstIP, err = normalizeIP(dstIP)
	if err != nil {
		return Flow{}, fmt.Errorf("destination IP: %w", err)
	}
	return Flow{
		Protocol:   strings.ToLower(proto),
		SourceIP:   srcIP,
		SourcePort: srcPort,
		DestIP:     dstIP,
		DestPort:   dstPort,
	}, nil
}

func stringValue(raw json.RawMessage) (string, error) {
	var value string
	if len(raw) == 0 || string(raw) == "null" {
		return "", errors.New("value is missing")
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", err
	}
	if strings.TrimSpace(value) == "" {
		return "", errors.New("value is empty")
	}
	return value, nil
}

func portValue(raw json.RawMessage) (uint16, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, errors.New("value is missing")
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err == nil {
		value, err := strconv.ParseUint(number.String(), 10, 16)
		if err != nil {
			return 0, err
		}
		return uint16(value), nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return 0, err
	}
	value, err := strconv.ParseUint(text, 10, 16)
	if err != nil {
		return 0, err
	}
	return uint16(value), nil
}

func parseTimestamp(raw json.RawMessage) (time.Time, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return time.Time{}, errors.New("value is missing")
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		for _, layout := range []string{
			time.RFC3339Nano,
			"2006-01-02T15:04:05.999999-07:00",
			"2006-01-02T15:04:05.999999-0700",
		} {
			if ts, parseErr := time.Parse(layout, text); parseErr == nil {
				return ts.UTC(), nil
			}
		}
		return time.Time{}, fmt.Errorf("unsupported timestamp %q", text)
	}

	var number json.Number
	if err := json.Unmarshal(raw, &number); err != nil {
		return time.Time{}, err
	}
	seconds, err := strconv.ParseFloat(number.String(), 64)
	if err != nil {
		return time.Time{}, err
	}
	whole, fraction := int64(seconds), seconds-float64(int64(seconds))
	return time.Unix(whole, int64(fraction*float64(time.Second))).UTC(), nil
}

func normalizeIP(value string) (string, error) {
	ip := net.ParseIP(value)
	if ip == nil {
		return "", fmt.Errorf("invalid address %q", value)
	}
	return ip.String(), nil
}

func makeEvent(ts time.Time, flow Flow, raw []byte) Event {
	copyOfRaw := append(json.RawMessage(nil), bytes.TrimSpace(raw)...)
	return Event{
		Timestamp: ts,
		Flow:      flow,
		Key:       flowKey(flow),
		Raw:       copyOfRaw,
		ID:        string(copyOfRaw),
	}
}

func flowKey(flow Flow) string {
	endpoints := []string{
		net.JoinHostPort(flow.SourceIP, strconv.Itoa(int(flow.SourcePort))),
		net.JoinHostPort(flow.DestIP, strconv.Itoa(int(flow.DestPort))),
	}
	sort.Strings(endpoints)
	return strings.ToLower(flow.Protocol) + "|" + endpoints[0] + "|" + endpoints[1]
}

func (c *correlator) add(kind string, event Event) error {
	if event.Timestamp.After(c.maxSeen) {
		c.maxSeen = event.Timestamp
	}
	c.prune()

	var other []Event
	if kind == "suricata" {
		other = c.conns[event.Key]
	} else {
		other = c.alerts[event.Key]
	}
	for _, candidate := range other {
		if absDuration(event.Timestamp.Sub(candidate.Timestamp)) > c.window {
			continue
		}
		suricata, zeek := candidate, event
		if kind == "suricata" {
			suricata, zeek = event, candidate
		}
		pairID := suricata.ID + "\x00" + zeek.ID
		if _, exists := c.matched[pairID]; exists {
			continue
		}
		record := Correlation{
			Timestamp:  suricata.Timestamp,
			EventType:  "suricata_zeek_correlation",
			Rule:       "bidirectional_5tuple",
			WindowSecs: int(c.window.Seconds()),
			Flow:       suricata.Flow,
			Suricata:   suricata.Raw,
			Zeek:       zeek.Raw,
		}
		encoded, err := json.Marshal(record)
		if err != nil {
			return fmt.Errorf("encode record: %w", err)
		}
		if _, err := c.output.Write(append(encoded, '\n')); err != nil {
			return err
		}
		c.matched[pairID] = event.Timestamp
		c.emitted++
		log.Printf("wrote correlation %d for %s:%d -> %s:%d/%s", c.emitted, suricata.Flow.SourceIP, suricata.Flow.SourcePort, suricata.Flow.DestIP, suricata.Flow.DestPort, suricata.Flow.Protocol)
	}

	if kind == "suricata" {
		c.alerts[event.Key] = append(c.alerts[event.Key], event)
	} else {
		c.conns[event.Key] = append(c.conns[event.Key], event)
	}
	return nil
}

func (c *correlator) prune() {
	cutoff := c.maxSeen.Add(-c.window)
	for key, events := range c.alerts {
		kept := events[:0]
		for _, event := range events {
			if !event.Timestamp.Before(cutoff) {
				kept = append(kept, event)
			}
		}
		if len(kept) == 0 {
			delete(c.alerts, key)
		} else {
			c.alerts[key] = kept
		}
	}
	for key, events := range c.conns {
		kept := events[:0]
		for _, event := range events {
			if !event.Timestamp.Before(cutoff) {
				kept = append(kept, event)
			}
		}
		if len(kept) == 0 {
			delete(c.conns, key)
		} else {
			c.conns[key] = kept
		}
	}
	for key, timestamp := range c.matched {
		if timestamp.Before(cutoff) {
			delete(c.matched, key)
		}
	}
}

func absDuration(value time.Duration) time.Duration {
	if value < 0 {
		return -value
	}
	return value
}

func (t *fileTail) readNew(consume func([]byte)) error {
	info, err := os.Stat(t.path)
	if err != nil {
		return err
	}
	if !t.initialized {
		t.info = info
		t.offset = info.Size()
		t.initialized = true
		return nil
	}
	if !os.SameFile(t.info, info) || info.Size() < t.offset {
		t.info = info
		t.offset = 0
		t.pending = nil
	}

	file, err := os.Open(t.path)
	if err != nil {
		return err
	}
	defer file.Close()

	buffer := make([]byte, 64*1024)
	for {
		n, readErr := file.ReadAt(buffer, t.offset)
		if n > 0 {
			t.offset += int64(n)
			t.pending = append(t.pending, buffer[:n]...)
			for {
				newline := bytes.IndexByte(t.pending, '\n')
				if newline < 0 {
					break
				}
				line := bytes.TrimSuffix(t.pending[:newline], []byte{'\r'})
				if len(bytes.TrimSpace(line)) > 0 {
					consume(append([]byte(nil), line...))
				}
				t.pending = append(t.pending[:0], t.pending[newline+1:]...)
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return readErr
		}
		if n == 0 {
			break
		}
	}
	return nil
}
