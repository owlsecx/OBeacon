package main

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

type beacon struct {
	Key, Src, Dst, Port, Proc         string
	Count                             int
	First, Last                       time.Time
	Deltas                            []float64
	Median, Mean, MAD, RobustCV, Skew float64
	Sleep, JitterPct                  float64
	SizeMedian, SizeCV                float64
	HasSizes                          bool
	RegScore, PeriodScore, SkewScore  float64
	CountScore, SizeScore, Score      float64
	Verdict                           string
	Reasons                           []string
}

func groupKey(ev event, mode string) string {
	port := ev.port
	if port == "" {
		port = "?"
	}
	switch mode {
	case "pair":
		return orUnknown(ev.src) + " → " + ev.dst
	case "dstport":
		return ev.dst + ":" + port
	case "pairport":
		return orUnknown(ev.src) + " → " + ev.dst + ":" + port
	}
	return ev.dst
}

func orUnknown(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

func median(sorted []float64) float64 { return percentile(sorted, 50) }

func madOf(v []float64, med float64) float64 {
	d := make([]float64, len(v))
	for i, x := range v {
		d[i] = math.Abs(x - med)
	}
	sort.Float64s(d)
	return median(d)
}

func scoreBeacon(b *beacon, times []time.Time, sizes []float64) {
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	b.Count = len(times)
	b.First, b.Last = times[0], times[len(times)-1]
	if len(times) < 3 {
		b.Verdict = "insufficient"
		return
	}
	for i := 1; i < len(times); i++ {
		b.Deltas = append(b.Deltas, times[i].Sub(times[i-1]).Seconds())
	}
	sorted := append([]float64(nil), b.Deltas...)
	sort.Float64s(sorted)
	st := computeStats(b.Deltas)
	b.Mean = st.Mean
	b.Median = median(sorted)
	b.MAD = madOf(b.Deltas, b.Median)
	if b.Median > 0 {
		b.RobustCV = 1.4826 * b.MAD / b.Median
	} else {
		b.RobustCV = 10
	}
	q1, q3 := percentile(sorted, 25), percentile(sorted, 75)
	if q3-q1 > 1e-9 {
		b.Skew = (q3 + q1 - 2*b.Median) / (q3 - q1)
	}

	// harmonic periodicity: share of gaps within 15% of k × median (k = 1..4)
	regular := 0
	for _, d := range b.Deltas {
		if b.Median <= 0 {
			break
		}
		k := math.Round(d / b.Median)
		if k >= 1 && k <= 4 && math.Abs(d-k*b.Median) <= 0.15*b.Median*math.Max(1, k*0.6) {
			regular++
		}
	}
	b.PeriodScore = float64(regular) / float64(len(b.Deltas))
	b.RegScore = math.Exp(-2.5 * b.RobustCV)
	b.SkewScore = 1 - math.Min(1, math.Abs(b.Skew))
	b.CountScore = math.Min(1, float64(len(b.Deltas))/24)
	b.Sleep = b.Median
	if b.Median > 0 {
		b.JitterPct = math.Min(100, (percentile(sorted, 90)-percentile(sorted, 10))/(2*b.Median)*100)
	}

	weights := map[string]float64{"reg": 0.30, "period": 0.25, "skew": 0.15, "count": 0.15, "size": 0.15}
	if len(sizes) >= 3 {
		ss := append([]float64(nil), sizes...)
		sort.Float64s(ss)
		b.HasSizes = true
		b.SizeMedian = median(ss)
		if b.SizeMedian > 0 {
			b.SizeCV = 1.4826 * madOf(sizes, b.SizeMedian) / b.SizeMedian
		} else {
			b.SizeCV = 0
		}
		b.SizeScore = math.Exp(-2.5 * b.SizeCV)
	} else {
		weights["size"] = 0
	}
	total := 0.0
	for _, w := range weights {
		total += w
	}
	b.Score = 100 * (weights["reg"]*b.RegScore + weights["period"]*b.PeriodScore + weights["skew"]*b.SkewScore +
		weights["count"]*b.CountScore + weights["size"]*b.SizeScore) / total
	if b.Median < 1 {
		b.Score *= 0.5
		b.Reasons = append(b.Reasons, "sub-second gaps look like bursts, not a timer")
	}
	switch {
	case b.Score >= float64(CFG.LikelyScore):
		b.Verdict = "LIKELY BEACON"
	case b.Score >= float64(CFG.SuspectScore):
		b.Verdict = "SUSPICIOUS"
	default:
		b.Verdict = "benign"
	}
	if b.RegScore >= 0.75 {
		b.Reasons = append(b.Reasons, fmt.Sprintf("very regular intervals (robust CV %.2f)", b.RobustCV))
	}
	if b.PeriodScore >= 0.8 {
		b.Reasons = append(b.Reasons, fmt.Sprintf("%.0f%% of gaps are multiples of %s", b.PeriodScore*100, fmtSecs(b.Median)))
	}
	if b.HasSizes && b.SizeScore >= 0.75 {
		b.Reasons = append(b.Reasons, fmt.Sprintf("constant payload size (~%.0f bytes)", b.SizeMedian))
	}
	if b.CountScore < 0.5 {
		b.Reasons = append(b.Reasons, "few events — confidence is limited")
	}
	if b.RegScore < 0.3 && b.PeriodScore < 0.5 {
		b.Reasons = append(b.Reasons, "irregular timing typical of human activity")
	}
}

func analyze(events []event, mode string, minEvents int, filter string) []*beacon {
	type acc struct {
		b     *beacon
		times []time.Time
		sizes []float64
	}
	groups := map[string]*acc{}
	for _, ev := range events {
		key := groupKey(ev, mode)
		if filter != "" && !strings.Contains(strings.ToLower(key), strings.ToLower(filter)) {
			continue
		}
		a := groups[key]
		if a == nil {
			a = &acc{b: &beacon{Key: key, Src: ev.src, Dst: ev.dst, Port: ev.port, Proc: ev.proc}}
			groups[key] = a
		}
		if a.b.Proc == "" {
			a.b.Proc = ev.proc
		}
		a.times = append(a.times, ev.t)
		if ev.hasBytes {
			a.sizes = append(a.sizes, ev.bytes)
		}
	}
	var out []*beacon
	for _, a := range groups {
		if len(a.times) < minEvents {
			continue
		}
		scoreBeacon(a.b, a.times, a.sizes)
		out = append(out, a.b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Count > out[j].Count
	})
	return out
}

func verdictColor(v string) string {
	switch v {
	case "LIKELY BEACON":
		return cRed + cBold
	case "SUSPICIOUS":
		return cOrange
	default:
		return cGreen
	}
}

func scoreBar(score float64) string {
	clr := cGreen
	if score >= float64(CFG.LikelyScore) {
		clr = cRed
	} else if score >= float64(CFG.SuspectScore) {
		clr = cYellow
	}
	return hbar(score/100, 10, clr) + " " + color(fmt.Sprintf("%3.0f", score), clr+cBold)
}

func buildReport(title, target string, beacons []*beacon, st *parseStats, groupMode string) *Report {
	r := newReport(title, target)
	likely, suspect := 0, 0
	for _, b := range beacons {
		switch b.Verdict {
		case "LIKELY BEACON":
			likely++
		case "SUSPICIOUS":
			suspect++
		}
	}
	if st != nil {
		r.Add("Files", strconv.Itoa(st.Files))
		var fm []string
		for k, v := range st.Formats {
			fm = append(fm, fmt.Sprintf("%s×%d", k, v))
		}
		sort.Strings(fm)
		r.Add("Formats", strings.Join(fm, ", "))
		if st.NoDst > 0 {
			r.Note(fmt.Sprintf("%s line(s) with a time but no destination were left out.", groupDigits(int64(st.NoDst))))
		}
		for _, u := range st.Unread {
			r.Note("Not read completely: " + u)
		}
		r.Add("Lines", fmt.Sprintf("%s read · %s with time · %s filtered", groupDigits(int64(st.Lines)),
			groupDigits(int64(st.Parsed+st.Filtered+st.NoDst)), groupDigits(int64(st.Filtered))))
	}
	r.Add("Grouped by", groupNames[groupMode])
	r.Add("Analyzed", fmt.Sprintf("%d groups with ≥ %d events", len(beacons), CFG.MinEvents))
	r.AddRaw("Likely beacons", strconv.Itoa(likely), float64(likely), "", true)
	r.AddRaw("Suspicious", strconv.Itoa(suspect), float64(suspect), "", true)
	var rows [][]string
	for i, b := range beacons {
		if i >= CFG.TopN {
			break
		}
		name := b.Key
		if b.Proc != "" {
			name += " [" + b.Proc + "]"
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), trunc(name, 40), groupDigits(int64(b.Count)),
			fmtSecs(b.Median), fmt.Sprintf("%.0f%%", b.JitterPct), fmtDur(b.Last.Sub(b.First)),
			scoreBar(b.Score), color(b.Verdict, verdictColor(b.Verdict))})
	}
	if len(rows) > 0 {
		r.SetTable([]string{"#", "Destination", "Events", "Sleep", "Jitter", "Span", "Score", "Verdict"}, rows)
	}
	if len(beacons) > CFG.TopN {
		r.Note(fmt.Sprintf("%d more groups not shown (raise 'Rows to show' in Settings or use --top).", len(beacons)-CFG.TopN))
	}
	if len(beacons) == 0 {
		r.Note(fmt.Sprintf("No destination had at least %d events. Lower 'Minimum events' or check the log format.", CFG.MinEvents))
	}
	if likely > 0 {
		r.Note("Investigate LIKELY BEACON rows: check the process, the domain reputation, and whether the traffic is expected (updates, NTP, monitoring agents).")
	}
	return r
}

// detailReport explains one destination: stats, histogram and timeline.
func detailReport(b *beacon) *Report {
	r := newReport("Beacon Detail", b.Key)
	r.AddHL("Verdict", fmt.Sprintf("%s  (score %.0f/100)", b.Verdict, b.Score))
	if b.Proc != "" {
		r.Add("Process", b.Proc)
	}
	r.Add("Events", groupDigits(int64(b.Count)))
	r.Add("First / last", b.First.Format("2006-01-02 15:04:05")+"  →  "+b.Last.Format("2006-01-02 15:04:05"))
	r.Add("Span", fmtDur(b.Last.Sub(b.First)))
	r.AddRaw("Estimated sleep", fmtSecs(b.Sleep), b.Sleep, "s", true)
	r.AddRaw("Estimated jitter", fmt.Sprintf("%.0f%%", b.JitterPct), b.JitterPct, "%", true)
	r.Add("Mean / median gap", fmtSecs(b.Mean)+" / "+fmtSecs(b.Median))
	r.Add("MAD / robust CV", fmt.Sprintf("%s / %.3f", fmtSecs(b.MAD), b.RobustCV))
	r.Add("Bowley skew", fmt.Sprintf("%+.3f", b.Skew))
	if b.HasSizes {
		r.Add("Payload size", fmt.Sprintf("median %.0f bytes · CV %.3f", b.SizeMedian, b.SizeCV))
	}
	r.Add("Gap timeline", sparkline(b.Deltas, 50))
	parts := []string{
		fmt.Sprintf("regularity %.0f", b.RegScore*100), fmt.Sprintf("periodicity %.0f", b.PeriodScore*100),
		fmt.Sprintf("skew %.0f", b.SkewScore*100), fmt.Sprintf("count %.0f", b.CountScore*100),
	}
	if b.HasSizes {
		parts = append(parts, fmt.Sprintf("size %.0f", b.SizeScore*100))
	}
	r.Add("Score parts", strings.Join(parts, " · "))
	for _, why := range b.Reasons {
		r.Note(why)
	}
	// interval histogram (10 buckets between min and max gap)
	st := computeStats(b.Deltas)
	if st.Max > st.Min {
		const nb = 10
		counts := make([]int, nb)
		w := (st.Max - st.Min) / nb
		for _, d := range b.Deltas {
			i := int((d - st.Min) / w)
			counts[min(i, nb-1)]++
		}
		peak := 0
		for _, c := range counts {
			peak = max(peak, c)
		}
		// narrow ranges need precise labels (4.8m – 4.8m says nothing)
		label := fmtSecs
		if st.Max-st.Min < 600 {
			label = func(s float64) string { return strconv.FormatFloat(s, 'f', 1, 64) + "s" }
		}
		var rows [][]string
		for i, c := range counts {
			lo, hi := st.Min+float64(i)*w, st.Min+float64(i+1)*w
			rows = append(rows, []string{label(lo) + " – " + label(hi), strconv.Itoa(c), hbar(float64(c)/float64(peak), 30, cMagenta)})
		}
		r.SetTable([]string{"Gap range", "Count", "Distribution"}, rows)
	} else {
		r.Note("Every gap is identical — a perfect timer.")
	}
	return r
}
