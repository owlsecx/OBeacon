package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type event struct {
	t        time.Time
	src, dst string
	port     string
	bytes    float64
	hasBytes bool
	proc     string
}

type parseStats struct {
	Files, Lines, Parsed, NoTime, Filtered int
	NoDst                                  int      // a time but no destination: not a connection
	Unread                                 []string // files that could not be read to their end
	Formats                                map[string]int
}

var (
	ipv4Re      = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	ipPortRe    = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})[:.](\d{1,5})\b`)
	kvSrcRe     = regexp.MustCompile(`(?i)\b(?:src|src_ip|source|saddr|client|orig_h|SRC)=([^\s,;]+)`)
	kvDstRe     = regexp.MustCompile(`(?i)\b(?:dst|dst_ip|dest|destination|daddr|server|resp_h|DST|host)=([^\s,;]+)`)
	kvPortRe    = regexp.MustCompile(`(?i)\b(?:dport|dst_port|dpt|dest_port|resp_p|DPT)=(\d{1,5})\b`)
	kvBytesRe   = regexp.MustCompile(`(?i)\b(?:bytes|bytes_out|sent|size|len|orig_bytes)[=:]\s*(\d+)\b`)
	urlHostRe   = regexp.MustCompile(`(?i)\b(?:https?|wss?)://([a-z0-9.\-]+\.[a-z]{2,})(?::(\d+))?`)
	connectRe   = regexp.MustCompile(`(?i)\bCONNECT\s+([a-z0-9.\-]+\.[a-z]{2,}):(\d+)`)
	bracketTsRe = regexp.MustCompile(`\[([^\]]{10,40})\]`)
	epochRe     = regexp.MustCompile(`^\s*(\d{10}(?:\.\d+)?|\d{13})\b`)
	isoRe       = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	slashTsRe   = regexp.MustCompile(`\d{4}/\d{2}/\d{2}[ T]\d{2}:\d{2}:\d{2}`)
	syslogRe    = regexp.MustCompile(`^(?:<\d+>)?([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})`)
)

var tsLayouts = []string{
	time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05",
	"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02 15:04:05,999",
	"2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05-07:00", "2006-01-02T15:04:05-0700",
	"2006/01/02 15:04:05", "2006/01/02T15:04:05", "02/Jan/2006:15:04:05 -0700", "02/Jan/2006:15:04:05",
	"Jan _2 15:04:05", "Jan 2 15:04:05", "Mon Jan _2 15:04:05 2006", "01/02/2006 15:04:05", "2006-01-02T15:04:05Z07:00",
}

// parseTS parses a single timestamp string in any supported layout.
func parseTS(s string) (time.Time, bool) {
	s = strings.TrimSpace(strings.Trim(s, `"'[]`))
	if s == "" {
		return time.Time{}, false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		switch {
		case f > 1e11 && f < 1e14: // milliseconds
			return time.UnixMilli(int64(f)), true
		case f > 1e8 && f < 1e11:
			sec, frac := math.Modf(f)
			return time.Unix(int64(sec), int64(frac*1e9)), true
		}
		return time.Time{}, false
	}
	for _, l := range tsLayouts {
		if t, err := time.ParseInLocation(l, s, time.Local); err == nil {
			if t.Year() == 0 {
				now := time.Now()
				t = t.AddDate(now.Year(), 0, 0)
				if t.After(now.Add(24 * time.Hour)) {
					t = t.AddDate(-1, 0, 0)
				}
			}
			return t, true
		}
	}
	return time.Time{}, false
}

// lineTime extracts the timestamp from a free-form log line.
func lineTime(line string) (time.Time, bool) {
	if m := epochRe.FindStringSubmatch(line); m != nil {
		if t, ok := parseTS(m[1]); ok {
			return t, true
		}
	}
	if m := isoRe.FindString(line); m != "" {
		if t, ok := parseTS(strings.Replace(m, ",", ".", 1)); ok {
			return t, true
		}
	}
	if m := slashTsRe.FindString(line); m != "" {
		if t, ok := parseTS(m); ok {
			return t, true
		}
	}
	if m := bracketTsRe.FindStringSubmatch(line); m != nil {
		if t, ok := parseTS(m[1]); ok {
			return t, true
		}
	}
	if m := syslogRe.FindStringSubmatch(line); m != nil {
		if t, ok := parseTS(m[1]); ok {
			return t, true
		}
	}
	return time.Time{}, false
}

func cleanHost(h string) string {
	h = strings.Trim(strings.TrimSpace(h), `"'[]`)
	if host, _, err := net.SplitHostPort(h); err == nil && strings.Count(h, ":") == 1 {
		h = host
	}
	return strings.ToLower(h)
}

// parseTextLine handles free-form lines: key=value, ip:port pairs, URLs.
func parseTextLine(line string) (event, bool) {
	t, ok := lineTime(line)
	if !ok {
		return event{}, false
	}
	ev := event{t: t}
	if m := kvSrcRe.FindStringSubmatch(line); m != nil {
		ev.src = cleanHost(m[1])
	}
	if m := kvDstRe.FindStringSubmatch(line); m != nil {
		ev.dst = cleanHost(m[1])
	}
	if m := kvPortRe.FindStringSubmatch(line); m != nil {
		ev.port = m[1]
	}
	if ev.dst == "" {
		if m := connectRe.FindStringSubmatch(line); m != nil {
			ev.dst, ev.port = strings.ToLower(m[1]), m[2]
		} else if m := urlHostRe.FindStringSubmatch(line); m != nil {
			ev.dst = strings.ToLower(m[1])
			if m[2] != "" {
				ev.port = m[2]
			}
		}
	}
	if ev.dst == "" || ev.src == "" {
		pairs := ipPortRe.FindAllStringSubmatch(line, -1)
		ips := ipv4Re.FindAllString(line, -1)
		switch {
		case len(pairs) >= 2: // "a.b.c.d:p -> w.x.y.z:q"
			if ev.src == "" {
				ev.src = pairs[0][1]
			}
			if ev.dst == "" {
				ev.dst, ev.port = pairs[len(pairs)-1][1], pairs[len(pairs)-1][2]
			}
		case len(ips) >= 2:
			if ev.src == "" {
				ev.src = ips[0]
			}
			if ev.dst == "" {
				ev.dst = ips[len(ips)-1]
			}
		case len(ips) == 1:
			// a single IP in a web/proxy log is the client; otherwise the peer
			if ev.dst != "" && ev.src == "" {
				ev.src = ips[0]
			} else if ev.dst == "" {
				ev.dst = ips[0]
			}
		}
	}
	if ev.port == "" && ev.dst != "" {
		for _, p := range ipPortRe.FindAllStringSubmatch(line, -1) {
			if p[1] == ev.dst {
				ev.port = p[2]
			}
		}
	}
	if m := kvBytesRe.FindStringSubmatch(line); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			ev.bytes, ev.hasBytes = v, true
		}
	}
	if ev.dst == "" {
		ev.dst = "(unknown)"
	}
	return ev, true
}

var fieldAliases = map[string][]string{
	"time":  {"ts", "timestamp", "time", "@timestamp", "datetime", "date", "start", "starttime", "start_time", "first_seen", "event_time"},
	"src":   {"id.orig_h", "src", "src_ip", "srcip", "source", "source_ip", "sourceip", "client", "client_ip", "saddr", "orig_h", "local_address"},
	"dst":   {"id.resp_h", "dst", "dst_ip", "dstip", "dest", "dest_ip", "destination", "destination_ip", "daddr", "resp_h", "server", "server_ip", "remote", "remote_address", "host", "domain", "query"},
	"port":  {"id.resp_p", "dst_port", "dstport", "dport", "dest_port", "destination_port", "resp_p", "port", "remote_port"},
	"bytes": {"orig_bytes", "bytes", "bytes_out", "sent_bytes", "out_bytes", "size", "length", "len", "orig_ip_bytes", "total_bytes"},
}

// columnMap maps logical fields to column indexes in a header row.
func columnMap(header []string) map[string]int {
	idx := map[string]int{}
	for i, h := range header {
		h = strings.ToLower(strings.TrimSpace(strings.Trim(h, `"`)))
		for field, names := range fieldAliases {
			for rank, n := range names {
				if h == n {
					if cur, ok := idx[field+"_rank"]; !ok || rank < cur {
						idx[field] = i
						idx[field+"_rank"] = rank
					}
				}
			}
		}
	}
	return idx
}

func eventFromColumns(cols []string, m map[string]int) (event, bool) {
	get := func(f string) string {
		if i, ok := m[f]; ok && i < len(cols) {
			v := strings.TrimSpace(cols[i])
			if v == "-" || v == "(empty)" {
				return ""
			}
			return v
		}
		return ""
	}
	t, ok := parseTS(get("time"))
	if !ok {
		return event{}, false
	}
	ev := event{t: t, src: cleanHost(get("src")), dst: cleanHost(get("dst")), port: get("port")}
	if b := get("bytes"); b != "" {
		if v, err := strconv.ParseFloat(b, 64); err == nil {
			ev.bytes, ev.hasBytes = v, true
		}
	}
	if ev.dst == "" {
		ev.dst = "(unknown)"
	}
	return ev, true
}

func jsonString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

func flattenJSON(prefix string, v any, out map[string]string) {
	if m, ok := v.(map[string]any); ok {
		for k, val := range m {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			flattenJSON(key, val, out)
		}
		return
	}
	out[strings.ToLower(prefix)] = jsonString(v)
}

func eventFromJSON(line string) (event, bool) {
	var raw map[string]any
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	if dec.Decode(&raw) != nil {
		return event{}, false
	}
	flat := map[string]string{}
	flattenJSON("", raw, flat)
	keys := make([]string, 0, len(flat))
	vals := make([]string, 0, len(flat))
	for k, v := range flat {
		keys = append(keys, k)
		vals = append(vals, v)
	}
	m := columnMap(keys)
	// ECS-style nested names (source.ip, destination.port …)
	for i, k := range keys {
		field := ""
		switch k {
		case "source.ip", "src.ip", "source.address", "client.ip":
			field = "src"
		case "destination.ip", "dst.ip", "destination.address", "destination.domain", "server.ip", "url.domain":
			field = "dst"
		case "destination.port", "dst.port", "server.port", "url.port":
			field = "port"
		case "source.bytes", "network.bytes", "client.bytes":
			field = "bytes"
		}
		if _, ok := m[field]; field != "" && !ok {
			m[field] = i
		}
	}
	return eventFromColumns(vals, m)
}

func isPrivate(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") || host == "localhost"
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified()
}

func allowed(host string) bool {
	for _, a := range CFG.Allow {
		a = strings.ToLower(strings.TrimSpace(a))
		switch {
		case strings.Contains(a, "/"):
			if _, n, err := net.ParseCIDR(a); err == nil {
				if ip := net.ParseIP(host); ip != nil && n.Contains(ip) {
					return true
				}
			}
		case strings.HasPrefix(a, "*."):
			if strings.HasSuffix(host, a[1:]) || host == a[2:] {
				return true
			}
		case host == a:
			return true
		}
	}
	return false
}

// parseFile reads one log file in any supported format.
func parseFile(ctx context.Context, path string, st *parseStats, out *[]event) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st.Files++
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	var zeekCols map[string]int
	var zeekSep = "\t"
	var csvCols map[string]int
	format := ""
	lineNo := 0
	for sc.Scan() {
		if lineNo%4096 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		lineNo++
		line := sc.Text()
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		// Zeek TSV headers
		if strings.HasPrefix(trim, "#") {
			switch {
			case strings.HasPrefix(trim, "#separator"):
				if s := strings.TrimSpace(strings.TrimPrefix(trim, "#separator")); strings.HasPrefix(s, `\x`) {
					if b, err := hex.DecodeString(s[2:]); err == nil {
						zeekSep = string(b)
					}
				}
			case strings.HasPrefix(trim, "#fields"):
				cols := strings.Split(strings.TrimPrefix(line, "#fields"+zeekSep), zeekSep)
				if len(cols) <= 1 {
					cols = strings.Fields(strings.TrimPrefix(trim, "#fields"))
				}
				zeekCols = columnMap(cols)
				format = "zeek"
			}
			continue
		}
		st.Lines++
		var ev event
		ok := false
		switch {
		case zeekCols != nil:
			ev, ok = eventFromColumns(strings.Split(line, zeekSep), zeekCols)
		case strings.HasPrefix(trim, "{"):
			ev, ok = eventFromJSON(trim)
			if format == "" {
				format = "json"
			}
		case csvCols == nil && format == "" && lineNo == 1 && strings.Count(trim, ",") >= 2:
			rec, err := csv.NewReader(strings.NewReader(trim)).Read()
			if err == nil {
				m := columnMap(rec)
				if _, hasT := m["time"]; hasT {
					csvCols, format = m, "csv"
					st.Lines--
					continue
				}
			}
			ev, ok = parseTextLine(line)
		case csvCols != nil:
			rec, err := csv.NewReader(strings.NewReader(line)).Read()
			if err == nil {
				ev, ok = eventFromColumns(rec, csvCols)
			}
		default:
			ev, ok = parseTextLine(line)
		}
		if !ok {
			st.NoTime++
			continue
		}
		if format == "" {
			format = "text"
		}
		if ev.dst == "(unknown)" {
			st.NoDst++
			continue
		}
		if (CFG.IgnorePrivate && isPrivate(ev.dst)) || allowed(ev.dst) {
			st.Filtered++
			continue
		}
		st.Parsed++
		*out = append(*out, ev)
	}
	if format != "" {
		st.Formats[format]++
	}
	return sc.Err()
}

func collectFiles(root string) ([]string, error) {
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{root}, nil
	}
	var files []string
	exts := map[string]bool{".log": true, ".txt": true, ".csv": true, ".json": true, ".jsonl": true, ".ndjson": true, "": true}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if exts[ext] || regexp.MustCompile(`\.log\.\d+$`).MatchString(p) {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

func loadEvents(ctx context.Context, paths []string, show bool) ([]event, parseStats, error) {
	st := parseStats{Formats: map[string]int{}}
	var events []event
	var files []string
	for _, p := range paths {
		fl, err := collectFiles(p)
		if err != nil {
			return nil, st, err
		}
		files = append(files, fl...)
	}
	if len(files) == 0 {
		return nil, st, errors.New("no log files found")
	}
	for i, f := range files {
		if show {
			liveLine(fmt.Sprintf("  %s %s %s", color(string(spinFrames[i%len(spinFrames)]), cCyan),
				color(fmt.Sprintf("[%d/%d]", i+1, len(files)), cDim), color(trunc(f, 60), cWhite)))
		}
		if err := parseFile(ctx, f, &st, &events); err != nil {
			if ctx.Err() != nil {
				endLive()
				return nil, st, ctx.Err()
			}
			if len(files) == 1 {
				endLive()
				return nil, st, err
			}
			st.Unread = append(st.Unread, filepath.Base(f)+": "+err.Error())
		}
	}
	if show {
		endLive()
	}
	return events, st, nil
}
