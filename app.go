package main

import (
	"path/filepath"
	"strconv"
	"strings"
)

const (
	appName    = "OBeacon"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "C2 Beacon Hunter — Interval Analysis"
	appModules = "Logs │ Zeek │ CSV │ JSON │ Live Sockets │ Scoring │ Jitter"
	bannerWord = "OBEACON"
)

type Config struct {
	Group         string   `json:"group_by"`
	MinEvents     int      `json:"min_events"`
	TopN          int      `json:"top_n"`
	LikelyScore   int      `json:"likely_score"`
	SuspectScore  int      `json:"suspicious_score"`
	IgnorePrivate bool     `json:"ignore_private_destinations"`
	Allow         []string `json:"allow_list"`
	SaveDir       string   `json:"save_dir"`
	Clipboard     bool     `json:"clipboard"`
	MaxHistory    int      `json:"max_history"`
	UTC           bool     `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Group: "dst", MinEvents: 6, TopN: 25, LikelyScore: 80, SuspectScore: 60,
		SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	switch c.Group {
	case "dst", "pair", "dstport", "pairport":
	default:
		c.Group = "dst"
	}
	c.MinEvents = max(3, min(c.MinEvents, 10000))
	c.TopN = max(1, min(c.TopN, 1000))
	c.LikelyScore = max(1, min(c.LikelyScore, 100))
	c.SuspectScore = max(1, min(c.SuspectScore, c.LikelyScore))
}

var groupNames = map[string]string{
	"dst": "destination", "pair": "source → destination",
	"dstport": "destination:port", "pairport": "source → destination:port",
}

func toolSettings() []setting {
	return []setting{
		{"Group connections by", func() string { return groupNames[CFG.Group] }, func() {
			CFG.Group = map[string]string{"dst": "pair", "pair": "dstport", "dstport": "pairport", "pairport": "dst"}[CFG.Group]
		}},
		{"Minimum events", func() string { return strconv.Itoa(CFG.MinEvents) }, func() {
			CFG.MinEvents = askInt("Minimum events per destination", CFG.MinEvents, 3, 10000)
		}},
		{"Rows to show (top N)", func() string { return strconv.Itoa(CFG.TopN) }, func() {
			CFG.TopN = askInt("Rows to show", CFG.TopN, 1, 1000)
		}},
		{"Likely-beacon score", func() string { return strconv.Itoa(CFG.LikelyScore) }, func() {
			CFG.LikelyScore = askInt("Score for LIKELY BEACON", CFG.LikelyScore, 1, 100)
		}},
		{"Suspicious score", func() string { return strconv.Itoa(CFG.SuspectScore) }, func() {
			CFG.SuspectScore = askInt("Score for SUSPICIOUS", CFG.SuspectScore, 1, 100)
		}},
		{"Ignore private destinations", func() string { return onOff(CFG.IgnorePrivate) }, func() { CFG.IgnorePrivate = !CFG.IgnorePrivate }},
		{"Allow-list", func() string {
			if len(CFG.Allow) == 0 {
				return "(empty)"
			}
			return strings.Join(CFG.Allow, ", ")
		}, func() {
			hintMsg("IPs, CIDRs (10.0.0.0/8) or domains (*.microsoft.com). Comma separated; '-' clears.")
			s := askDefault("Allow-list", strings.Join(CFG.Allow, ","))
			CFG.Allow = nil
			if s != "-" {
				for _, p := range strings.Split(s, ",") {
					if p = strings.TrimSpace(p); p != "" {
						CFG.Allow = append(CFG.Allow, p)
					}
				}
			}
		}},
	}
}
