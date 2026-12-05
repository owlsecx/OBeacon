package main

import (
	"context"
	"fmt"
	"strconv"
	"time"
)

func askGroup() string {
	section("Grouping")
	ch := menuChoice([][2]string{
		{"1", "By destination            (default — one row per server)"},
		{"2", "By source → destination   (which host beacons where)"},
		{"3", "By destination:port"},
		{"4", "By source → destination:port"},
	}, "Choose")
	return map[string]string{"1": "dst", "2": "pair", "3": "dstport", "4": "pairport"}[ch]
}

// inspectLoop lets the user open the detail view of any row.
func inspectLoop() {
	if len(last.beacons) == 0 {
		return
	}
	for {
		fmt.Println()
		s := ask(fmt.Sprintf("Row # to inspect (1-%d, Enter to finish)", min(len(last.beacons), CFG.TopN)))
		if s == "" {
			return
		}
		i, err := strconv.Atoi(s)
		if err != nil || i < 1 || i > len(last.beacons) {
			errMsg("Invalid row number.")
			continue
		}
		finishReport(detailReport(last.beacons[i-1]))
	}
}

func moduleAnalyze(ctx context.Context) {
	printHeader("Analyze Log File")
	hintMsg("Firewall/proxy/web logs, Zeek conn.log, CSV with headers, JSON lines, syslog.")
	section("Input")
	path := askFile("Log file path")
	group := askGroup()
	filter := ask("Only destinations containing (Enter = all)")
	r, err := runAnalyzePaths(ctx, []string{path}, group, filter, true)
	if handleErr(err) {
		finishReport(r)
		inspectLoop()
	}
}

func moduleDirectory(ctx context.Context) {
	printHeader("Analyze Directory — every log at once")
	hintMsg("Scans *.log, *.log.N, *.txt, *.csv, *.json, *.jsonl recursively.")
	section("Input")
	dir := askDir("Directory", "")
	group := askGroup()
	r, err := runAnalyzePaths(ctx, []string{dir}, group, "", true)
	if handleErr(err) {
		finishReport(r)
		inspectLoop()
	}
}

func moduleManual(ctx context.Context) {
	printHeader("Manual Timestamps")
	hintMsg("Epoch seconds/ms or dates (2025-01-02 10:00:00), one per line or comma separated.")
	section("Input")
	r, err := runManual(askMultiline("Paste timestamps"))
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleLive(ctx context.Context) {
	printHeader("Live Beacon Monitor — this machine")
	hintMsg("Watches new outbound TCP connections and the process that made them.")
	section("Options")
	dur := askInt("Duration in seconds (0 = until Ctrl+C)", 300, 0, 86400)
	iv := askFloat("Poll interval in seconds", 1, 0.2, 30)
	if CFG.MinEvents > 4 {
		infoMsg(fmt.Sprintf("Minimum events is %d — short sessions may need a lower value in Settings.", CFG.MinEvents))
	}
	clearScreen()
	r, err := runLive(ctx, liveOpts{Duration: time.Duration(dur) * time.Second, Interval: time.Duration(iv * float64(time.Second))}, true)
	if handleErr(err) {
		finishReport(r)
		inspectLoop()
	}
}

func moduleSample(ctx context.Context) {
	printHeader("Generate Sample Log — for testing")
	section("Options")
	iv := askFloat("Beacon interval in seconds", 60, 1, 86400)
	jit := askFloat("Beacon jitter %", 10, 0, 90)
	count := askInt("Beacon check-ins", 60, 5, 100000)
	noise := askYN("Add noise (slow beacon, browsing, DNS)?", true)
	section("Format")
	f := map[string]string{"1": "text", "2": "zeek", "3": "csv", "4": "json"}[menuChoice([][2]string{
		{"1", "Plain text (key=value)"}, {"2", "Zeek conn.log (TSV)"}, {"3", "CSV with header"}, {"4", "JSON lines"},
	}, "Choose")]
	data, evs := generateSample(sampleOpts{Interval: iv, Jitter: jit, Count: count, Format: f, Noise: noise, Seed: time.Now().UnixNano()})
	ext := map[string]string{"text": ".log", "zeek": ".log", "csv": ".csv", "json": ".jsonl"}[f]
	path := saveToLocation(data, "beacon_sample_"+f+ext)
	if path == "" {
		return
	}
	infoMsg(fmt.Sprintf("%s events. 203.0.113.9 beacons every %s ±%.0f%%.", groupDigits(int64(len(evs))), fmtSecs(iv), jit))
	if noise {
		infoMsg("198.51.100.23 is a slow, jittery beacon; 93.184.216.34 and 8.8.8.8 are normal traffic.")
	}
	logResult("Generate Sample", path, fmt.Sprintf("%d events", len(evs)))
	if askYN("Analyze it now?", true) {
		r, err := runAnalyzePaths(ctx, []string{path}, CFG.Group, "", true)
		if handleErr(err) {
			finishReport(r)
			inspectLoop()
		}
	}
}

func moduleExplain(ctx context.Context) {
	printHeader("How Scoring Works")
	rows := [][]string{
		{"Regularity", "30%", "exp(-2.5 × robust CV). Robust CV = 1.4826·MAD / median gap — outliers barely move it."},
		{"Periodicity", "25%", "Share of gaps close to 1×, 2×, 3× or 4× the median — tolerates missed check-ins."},
		{"Skew", "15%", "1 − |Bowley skew|. Timers with jitter stay symmetric around the sleep value."},
		{"Count", "15%", "More check-ins → more confidence (full at 25 events)."},
		{"Payload size", "15%", "Beacons send near-constant sizes. Used only when the log has byte counts."},
	}
	section("Score components (0–100)")
	table([]string{"Factor", "Weight", "Meaning"}, rows, []string{cCyan, cYellow, cWhite})
	section("Verdicts")
	kv("LIKELY", fmt.Sprintf("score ≥ %d", CFG.LikelyScore))
	kv("SUSPICIOUS", fmt.Sprintf("score ≥ %d", CFG.SuspectScore))
	kv("Sleep", "median gap between connections")
	kv("Jitter", "(P90 − P10) / (2 × median) — matches C2 'jitter %' settings")
	section("Tips")
	hintMsg("Group by source → destination to see which internal host is beaconing.")
	hintMsg("Allow-list update servers, NTP and monitoring agents in Settings to cut noise.")
	hintMsg("Longer captures (hours) give far more reliable scores than a few minutes.")
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Analyze Log File", "Text, syslog, proxy, Zeek, CSV, JSON lines", moduleAnalyze},
		{"2", cGreen, "Analyze Directory", "Every log file in a folder at once", moduleDirectory},
		{"3", cGreen, "Manual Timestamps", "Paste timestamps, get the interval analysis", moduleManual},
		{"4", cCyan, "Live Beacon Monitor", "Watch new connections + process names", moduleLive},
		{"5", cMagenta, "Generate Sample Log", "Synthetic beacon + noise in 4 formats", moduleSample},
		{"6", cMagenta, "How Scoring Works", "Factors, weights and verdicts", moduleExplain},
		{"S", cYellow, "Settings", "Grouping, thresholds, allow-list", moduleSettings},
		{"H", cYellow, "History", "View & search past analyses", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("SUPPORTED LOGS")
	h.Rows("Text      : any line with a timestamp + IPs / key=value / URL",
		"Syslog    : iptables/ufw (SRC= DST= DPT=), sshd, etc.",
		"Web/proxy : Apache/Nginx combined, Squid, CONNECT host:port",
		"Zeek      : conn.log TSV (#fields header) or JSON",
		"CSV       : header row with time/src/dst/port/bytes columns",
		"JSON      : one object per line (ts, src, dst, dst_port, bytes…)",
		"Times     : epoch s/ms, ISO-8601, 2006/01/02, [02/Jan/2006:…], syslog")
	h.End()
	h.Hdr("READING THE RESULTS")
	h.Rows("Sleep  = median gap · Jitter = spread of gaps around the sleep",
		"Score  = regularity + periodicity + skew + count + payload size",
		"Enter a row # after an analysis to open its detail view")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OBeacon --help",
		"OBeacon --file /var/log/proxy.log --group pair",
		"OBeacon --dir ./logs --min 10 --top 50 --json > beacons.json",
		"OBeacon --file conn.log --inspect 203.0.113.9",
		"OBeacon --times '1700000000,1700000060,1700000121,1700000180'",
		"OBeacon --live -t 600         OBeacon --sample s.log --format zeek")
	h.End()
}
