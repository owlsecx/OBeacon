// OBeacon — C2 beacon hunter (defensive log & live-connection analysis).
//
// Reads connection logs (plain text, syslog, Apache/Nginx/proxy, Zeek conn.log
// TSV+JSON, CSV, JSON lines) or watches /proc/net/tcp, groups connections by
// destination, and scores each for beaconing: interval regularity (MAD),
// harmonic periodicity, skew, count and payload-size consistency — with a sleep
// / jitter estimate and an explanation per destination.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+ (standard library only)
package main
