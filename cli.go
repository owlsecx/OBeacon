package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OBeacon [ACTION] [OPTIONS]        (no arguments = interactive menu)")
	u.H("Actions")
	u.F("--file PATH[,PATH…]", "Analyze one or more log files")
	u.F("--dir PATH", "Analyze every log in a directory")
	u.F("--times 'T1,T2,T3…'", "Analyze a list of timestamps")
	u.F("--live", "Watch new connections on this machine")
	u.F("--sample OUT", "Write a synthetic sample log")
	u.H("Options")
	u.F("--group dst|pair|dstport|pairport", "How connections are grouped")
	u.F("--min N", "Minimum events per group")
	u.F("--top N", "Rows to show")
	u.F("--filter TEXT", "Only groups containing TEXT")
	u.F("--inspect KEY", "Detail view of the group containing KEY")
	u.F("--ignore-private", "Skip private / local destinations")
	u.F("--allow LIST", "Comma list of IPs, CIDRs, *.domains to skip")
	u.F("-t, --duration SEC", "Live monitor duration (0 = until Ctrl+C)")
	u.F("--interval SEC", "Live poll interval (default 1)")
	u.F("--format text|zeek|csv|json", "Sample format")
	u.F("--beacon SEC", "Sample beacon interval (default 60)")
	u.F("--jitter PCT", "Sample jitter percent (default 10)")
	u.F("--count N", "Sample check-ins (default 60)")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Also save the report (.txt .json .html)")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status: 0 = nothing found, 3 = at least one LIKELY BEACON (handy for alerts).")
	u.H("Examples")
	for _, e := range []string{
		"OBeacon --sample /tmp/s.log --format zeek && OBeacon --file /tmp/s.log",
		"OBeacon --file fw.log --group pair --ignore-private",
		"OBeacon --dir /var/log/squid --top 20 --save ~/beacons.txt",
		"OBeacon --live -t 900 --min 4",
	} {
		u.E(e)
	}
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		file, dir, times, sample, group, filter, inspect, allow, format, saveFile string
		live, ignorePriv, jsonOut, noCol, version, help                           bool
		minEv, top, dur, count                                                    int
		interval, beaconIv, jitter                                                float64
	)
	fs.StringVar(&file, "file", "", "")
	fs.StringVar(&dir, "dir", "", "")
	fs.StringVar(&times, "times", "", "")
	fs.BoolVar(&live, "live", false, "")
	fs.StringVar(&sample, "sample", "", "")
	fs.StringVar(&group, "group", "", "")
	fs.IntVar(&minEv, "min", 0, "")
	fs.IntVar(&top, "top", 0, "")
	fs.StringVar(&filter, "filter", "", "")
	fs.StringVar(&inspect, "inspect", "", "")
	fs.BoolVar(&ignorePriv, "ignore-private", false, "")
	fs.StringVar(&allow, "allow", "", "")
	fs.IntVar(&dur, "duration", -1, "")
	fs.IntVar(&dur, "t", -1, "")
	fs.Float64Var(&interval, "interval", 1, "")
	fs.StringVar(&format, "format", "text", "")
	fs.Float64Var(&beaconIv, "beacon", 60, "")
	fs.Float64Var(&jitter, "jitter", 10, "")
	fs.IntVar(&count, "count", 60, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&version, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if version {
		fmt.Println(appName, appVersion)
		return 0
	}
	if len(pos) > 0 && file == "" && dir == "" {
		file = strings.Join(pos, ",")
	}
	if group != "" {
		if _, ok := groupNames[group]; !ok {
			return cliFail("--group must be dst, pair, dstport or pairport")
		}
		CFG.Group = group
	}
	if minEv > 0 {
		CFG.MinEvents = max(3, minEv)
	}
	if top > 0 {
		CFG.TopN = top
	}
	if ignorePriv {
		CFG.IgnorePrivate = true
	}
	if allow != "" {
		for _, a := range strings.Split(allow, ",") {
			if a = strings.TrimSpace(a); a != "" {
				CFG.Allow = append(CFG.Allow, a)
			}
		}
	}
	installSignals()
	ctx := beginOp()
	defer endOp()
	show := !jsonOut

	var r *Report
	switch {
	case sample != "":
		if _, ok := map[string]bool{"text": true, "zeek": true, "csv": true, "json": true}[format]; !ok {
			return cliFail("--format must be text, zeek, csv or json")
		}
		if beaconIv < 1 || jitter < 0 || jitter > 90 || count < 5 {
			return cliFail("sample needs --beacon ≥ 1, --jitter 0–90 and --count ≥ 5")
		}
		data, evs := generateSample(sampleOpts{Interval: beaconIv, Jitter: jitter, Count: count, Format: format, Noise: true, Seed: time.Now().UnixNano()})
		target := cleanPath(sample)
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r = newReport("Generate Sample", target)
		r.AddHL("Events", groupDigits(int64(len(evs))))
		r.Add("Format", format)
		r.Add("Beacon", fmt.Sprintf("203.0.113.9 every %s ±%.0f%%", fmtSecs(beaconIv), jitter))
		return cliFinish(r, nil, jsonOut, saveFile)
	case times != "":
		r, err = runManual(times)
	case live:
		d := dur
		if d < 0 {
			d = 0
		}
		if interval < 0.2 {
			interval = 0.2
		}
		if show && stdoutTTY {
			clearScreen()
		}
		r, err = runLive(ctx, liveOpts{Duration: time.Duration(d) * time.Second, Interval: time.Duration(interval * float64(time.Second))}, show)
	case file != "" || dir != "":
		var paths []string
		for _, p := range strings.Split(file, ",") {
			if p = strings.TrimSpace(p); p != "" {
				paths = append(paths, cleanPath(p))
			}
		}
		if dir != "" {
			paths = append(paths, cleanPath(dir))
		}
		r, err = runAnalyzePaths(ctx, paths, CFG.Group, filter, show)
		if err == nil && inspect != "" {
			for _, b := range last.beacons {
				if strings.Contains(b.Key, inspect) {
					r = detailReport(b)
					break
				}
			}
			if r.Test != "Beacon Detail" {
				return cliFinish(nil, fmt.Errorf("no analyzed group contains %q", inspect), jsonOut, "")
			}
		}
	default:
		return cliFail("no action selected (try --file, --dir, --times, --live or --sample)")
	}
	code := cliFinish(r, err, jsonOut, saveFile)
	if code == 0 {
		for _, b := range last.beacons {
			if b.Verdict == "LIKELY BEACON" {
				return 3
			}
		}
	}
	return code
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
