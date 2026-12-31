package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	mrand "math/rand"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type lastRun struct {
	beacons []*beacon
}

var last lastRun

func runAnalyzePaths(ctx context.Context, paths []string, groupMode, filter string, show bool) (*Report, error) {
	events, st, err := loadEvents(ctx, paths, show)
	if err != nil {
		return nil, err
	}
	if len(events) == 0 && st.Filtered > 0 {
		return nil, fmt.Errorf("all %d connections are private or on the allow-list", st.Filtered)
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("no timestamped connections found (%d lines read). Supported: text with timestamps, Zeek conn.log, CSV with headers, JSON lines", st.Lines)
	}
	beacons, _ := withSpinner("Scoring connections…", func() ([]*beacon, error) {
		return analyze(events, groupMode, CFG.MinEvents, filter), nil
	})
	last.beacons = beacons
	return buildReport("Beacon Analysis", strings.Join(paths, ", "), beacons, &st, groupMode), nil
}

var splitTimesRe = regexp.MustCompile(`[,;\n]+`)

func runManual(input string) (*Report, error) {
	var times []time.Time
	var bad []string
	parts := splitTimesRe.Split(input, -1)
	if len(parts) == 1 {
		parts = strings.Fields(input)
	}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		t, ok := parseTS(p)
		if !ok {
			t, ok = lineTime(p)
		}
		if !ok {
			bad = append(bad, p)
			continue
		}
		times = append(times, t)
	}
	if len(times) < 3 {
		return nil, fmt.Errorf("need at least 3 valid timestamps (got %d)", len(times))
	}
	b := &beacon{Key: "manual series", Dst: "manual"}
	scoreBeacon(b, times, nil)
	last.beacons = []*beacon{b} // the exit status speaks about this series too
	r := detailReport(b)
	r.Test = "Manual Timestamp Analysis"
	r.Target = fmt.Sprintf("%d timestamps", len(times))
	if len(bad) > 0 {
		r.Note(fmt.Sprintf("%d value(s) could not be parsed: %s", len(bad), trunc(strings.Join(bad, ", "), 80)))
	}
	return r, nil
}

type sampleOpts struct {
	Interval float64 // seconds
	Jitter   float64 // percent
	Count    int
	Format   string // text | zeek | csv | json
	Noise    bool
	Seed     int64
}

func generateSample(o sampleOpts) ([]byte, []event) {
	rng := mrand.New(mrand.NewSource(o.Seed))
	span := o.Interval * float64(o.Count)
	start := time.Now().Add(-time.Duration(span*1.05) * time.Second).Truncate(time.Second)
	var evs []event
	add := func(t time.Time, src, dst, port string, size float64) {
		evs = append(evs, event{t: t, src: src, dst: dst, port: port, bytes: math.Round(size), hasBytes: true})
	}
	// primary beacon
	t := start
	for i := 0; i < o.Count; i++ {
		add(t, "10.0.0.5", "203.0.113.9", "443", 512*(1+rng.NormFloat64()*0.01))
		j := 1 + (rng.Float64()*2-1)*o.Jitter/100
		t = t.Add(time.Duration(o.Interval*j*1e9) * time.Nanosecond)
	}
	if o.Noise {
		// slow beacon with heavier jitter and a few missed check-ins
		slow := o.Interval * 5
		t = start
		for i := 0; t.Before(start.Add(time.Duration(span) * time.Second)); i++ {
			if i%7 != 3 {
				add(t, "10.0.0.8", "198.51.100.23", "8443", 1024*(1+rng.NormFloat64()*0.03))
			}
			t = t.Add(time.Duration(slow*(1+(rng.Float64()*2-1)*0.25)*1e9) * time.Nanosecond)
		}
		// human browsing: bursty, irregular
		t = start
		for t.Before(start.Add(time.Duration(span) * time.Second)) {
			burst := 1 + rng.Intn(6)
			for k := 0; k < burst; k++ {
				add(t, "10.0.0.5", "93.184.216.34", "443", 800+rng.Float64()*60000)
				t = t.Add(time.Duration(200+rng.Intn(3000)) * time.Millisecond)
			}
			t = t.Add(time.Duration(rng.ExpFloat64()*o.Interval*3*1e9) * time.Nanosecond)
		}
		// DNS lookups at random
		t = start
		for t.Before(start.Add(time.Duration(span) * time.Second)) {
			add(t, "10.0.0.5", "8.8.8.8", "53", 60+rng.Float64()*40)
			t = t.Add(time.Duration(rng.ExpFloat64()*o.Interval*1.5*1e9) * time.Nanosecond)
		}
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].t.Before(evs[j].t) })
	var b strings.Builder
	switch o.Format {
	case "zeek":
		b.WriteString("#separator \\x09\n#set_separator\t,\n#path\tconn\n")
		b.WriteString("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\tresp_bytes\n")
		b.WriteString("#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tcount\n")
		for i, e := range evs {
			fmt.Fprintf(&b, "%.6f\tC%08x\t%s\t%d\t%s\t%s\ttcp\t%.0f\t%d\n", float64(e.t.UnixNano())/1e9, i, e.src, 40000+i%20000, e.dst, e.port, e.bytes, 200+i%300)
		}
	case "csv":
		b.WriteString("timestamp,src_ip,dst_ip,dst_port,bytes\n")
		for _, e := range evs {
			fmt.Fprintf(&b, "%s,%s,%s,%s,%.0f\n", e.t.Format(time.RFC3339), e.src, e.dst, e.port, e.bytes)
		}
	case "json":
		for _, e := range evs {
			line, _ := json.Marshal(map[string]any{"ts": float64(e.t.UnixNano()) / 1e9, "src": e.src, "dst": e.dst, "dst_port": e.port, "bytes": e.bytes})
			b.Write(line)
			b.WriteByte('\n')
		}
	default:
		for _, e := range evs {
			fmt.Fprintf(&b, "%s src=%s dst=%s dport=%s bytes=%.0f\n", e.t.Format("2006-01-02 15:04:05"), e.src, e.dst, e.port, e.bytes)
		}
	}
	return []byte(b.String()), evs
}

type sockKey struct {
	local, remote string
	inode         string
}

func parseProcAddr(s string, v6 bool) (string, string) {
	hostHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return "", ""
	}
	port, _ := strconv.ParseUint(portHex, 16, 16)
	raw, err := hex.DecodeString(hostHex)
	if err != nil {
		return "", ""
	}
	// each 32-bit word is stored little-endian
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	ip := net.IP(raw)
	if v6 {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
	}
	return ip.String(), strconv.FormatUint(port, 10)
}

type liveConn struct {
	src, lport, dst, port, inode string
}

// key identifies one TCP connection by its 4-tuple, so the same socket is
// counted once while it moves from ESTABLISHED to TIME_WAIT.
func (c liveConn) key() string { return c.src + ":" + c.lport + ">" + c.dst + ":" + c.port }

// outbound states: established, syn-sent and the closing states that keep
// short-lived connections visible for a while after they end.
var trackStates = map[string]bool{"01": true, "02": true, "04": true, "05": true, "06": true, "08": true, "09": true, "0B": true}

func readSockets() ([]liveConn, error) {
	var out []liveConn
	found := false
	listening := map[string]bool{}
	var rows [][]string
	for _, f := range []struct {
		path string
		v6   bool
	}{{"/proc/net/tcp", false}, {"/proc/net/tcp6", true}} {
		data, err := os.ReadFile(f.path)
		if err != nil {
			continue
		}
		found = true
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fl := strings.Fields(line)
			if len(fl) < 10 {
				continue
			}
			if fl[3] == "0A" { // LISTEN
				_, lport := parseProcAddr(fl[1], f.v6)
				listening[lport] = true
				continue
			}
			if f.v6 {
				fl = append(fl, "v6")
			}
			rows = append(rows, fl)
		}
	}
	if !found {
		return nil, errors.New("cannot read /proc/net/tcp (Linux only)")
	}
	for _, fl := range rows {
		if !trackStates[fl[3]] {
			continue
		}
		v6 := fl[len(fl)-1] == "v6"
		lip, lport := parseProcAddr(fl[1], v6)
		if listening[lport] { // inbound connection to a local service
			continue
		}
		rip, rport := parseProcAddr(fl[2], v6)
		ip := net.ParseIP(rip)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		out = append(out, liveConn{src: lip, lport: lport, dst: rip, port: rport, inode: fl[9]})
	}
	return out, nil
}

// inodeOwners maps socket inodes to "name(pid)" for processes we can inspect.
func inodeOwners(want map[string]bool) map[string]string {
	res := map[string]string{}
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		pid := p.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		fds, err := os.ReadDir("/proc/" + pid + "/fd")
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink("/proc/" + pid + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			ino := link[8 : len(link)-1]
			if want[ino] {
				comm, _ := os.ReadFile("/proc/" + pid + "/comm")
				res[ino] = strings.TrimSpace(string(comm)) + "(" + pid + ")"
			}
		}
	}
	return res
}

type liveOpts struct {
	Duration time.Duration // 0 = until Ctrl+C
	Interval time.Duration
}

func runLive(ctx context.Context, o liveOpts, show bool) (*Report, error) {
	if _, err := readSockets(); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	procOf := map[string]string{}
	var events []event
	start := time.Now()
	// sockets already open at start are not new connections
	if conns, err := readSockets(); err == nil {
		for _, c := range conns {
			seen[c.key()] = true
		}
	}
	tick := time.NewTicker(o.Interval)
	defer tick.Stop()
	var deadline <-chan time.Time
	if o.Duration > 0 {
		t := time.NewTimer(o.Duration)
		defer t.Stop()
		deadline = t.C
	}
	live := show && stdoutTTY
	if live {
		fmt.Print(cursorHide)
		defer fmt.Print(cursorShow)
	}
	stopped := false
loop:
	for {
		select {
		case <-ctx.Done():
			stopped = true
			break loop
		case <-deadline:
			break loop
		case now := <-tick.C:
			conns, err := readSockets()
			if err != nil {
				return nil, err
			}
			want := map[string]bool{}
			var fresh []liveConn
			for _, c := range conns {
				k := c.key()
				if seen[k] {
					continue
				}
				seen[k] = true
				fresh = append(fresh, c)
				if c.inode != "0" {
					want[c.inode] = true
				}
			}
			if len(want) > 0 {
				for ino, name := range inodeOwners(want) {
					procOf[ino] = name
				}
			}
			for _, c := range fresh {
				events = append(events, event{t: now, src: c.src, dst: c.dst, port: c.port, proc: procOf[c.inode]})
			}
			if live {
				renderLive(events, start, o)
			} else if show {
				for _, c := range fresh {
					fmt.Printf("%s  new %s:%s  %s\n", now.Format("15:04:05"), c.dst, c.port, procOf[c.inode])
				}
			}
		}
	}
	if live {
		fmt.Println()
	}
	mode := CFG.Group
	if mode == "dst" {
		mode = "dstport"
	}
	var filtered []event
	for _, e := range events {
		if (CFG.IgnorePrivate && isPrivate(e.dst)) || allowed(e.dst) {
			continue
		}
		filtered = append(filtered, e)
	}
	beacons := analyze(filtered, mode, CFG.MinEvents, "")
	last.beacons = beacons
	r := buildReport("Live Beacon Monitor", "this host", beacons, nil, mode)
	r.Metrics = append([]Metric{{Name: "Duration", Value: fmtDur(time.Since(start))},
		{Name: "New connections", Value: groupDigits(int64(len(events)))}}, r.Metrics...)
	if stopped {
		r.Note("Stopped by user.")
	}
	r.Note("Connections that stay open (keep-alive) count once; beacons that reconnect each time are what this finds.")
	if os.Geteuid() != 0 {
		r.Note("Run as root to see the process names of other users' connections.")
	}
	return r, nil
}

func renderLive(events []event, start time.Time, o liveOpts) {
	type agg struct {
		dst, port, proc string
		times           []time.Time
	}
	m := map[string]*agg{}
	for _, e := range events {
		k := e.dst + ":" + e.port
		a := m[k]
		if a == nil {
			a = &agg{dst: e.dst, port: e.port}
			m[k] = a
		}
		if e.proc != "" {
			a.proc = e.proc
		}
		a.times = append(a.times, e.t)
	}
	var list []*agg
	for _, a := range m {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool { return len(list[i].times) > len(list[j].times) })
	var b strings.Builder
	nl := "\033[K\n"
	w := lineWidth()
	b.WriteString("\033[H")
	b.WriteString(color(strings.Repeat("─", w), cCyan) + nl)
	b.WriteString(color("  ◈  Live Beacon Monitor — new outbound connections", cBold+cCyan) + nl)
	b.WriteString(color(strings.Repeat("─", w), cCyan) + nl)
	el := time.Since(start).Round(time.Second)
	stopTxt := "Ctrl+C to stop and score"
	if o.Duration > 0 {
		stopTxt = fmt.Sprintf("%s of %s · Ctrl+C to stop", fmtDur(el), fmtDur(o.Duration))
	}
	b.WriteString(fmt.Sprintf("  %s %s", color("[*]", cYellow), color(fmt.Sprintf("Elapsed %s · %d new connections · %s", fmtDur(el), len(events), stopTxt), cDim)) + nl + nl)
	b.WriteString("  " + color(padRight("Remote", 24)+padRight("Process", 22)+padRight("Conns", 7)+padRight("Median gap", 12)+"Last seen", cCyan+cBold) + nl)
	b.WriteString(color("  "+strings.Repeat("─", 74), cDim) + nl)
	for i, a := range list {
		if i >= 18 {
			break
		}
		gap := "-"
		if len(a.times) >= 2 {
			var d []float64
			for k := 1; k < len(a.times); k++ {
				d = append(d, a.times[k].Sub(a.times[k-1]).Seconds())
			}
			sort.Float64s(d)
			gap = fmtSecs(median(d))
		}
		proc := a.proc
		if proc == "" {
			proc = "?"
		}
		b.WriteString("  " + color(padRight(trunc(a.dst+":"+a.port, 23), 24), cWhite) + color(padRight(trunc(proc, 21), 22), cMagenta) +
			color(padRight(strconv.Itoa(len(a.times)), 7), cGreen+cBold) + color(padRight(gap, 12), cWhite) +
			color(a.times[len(a.times)-1].Format("15:04:05"), cDim) + nl)
	}
	if len(list) == 0 {
		b.WriteString(color("  waiting for new connections…", cDim) + nl)
	}
	b.WriteString("\033[J")
	fmt.Print(b.String())
}
