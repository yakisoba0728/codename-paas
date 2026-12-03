package buildkit

import (
	"net/netip"
	"slices"
	"strings"
)

func restorePolicies(rules string) string {
	var result strings.Builder
	for line := range strings.SplitSeq(rules, "\n") {
		if strings.HasPrefix(line, "-A ") {
			result.WriteString(line + "\n")
		} else if chain, ok := strings.CutPrefix(line, ":"); ok {
			fields := strings.Fields(chain)
			result.WriteString("-P " + fields[0] + " " + fields[1] + "\n")
		}
	}
	return result.String()
}

func sameFilterRules(expected, actual string) bool {
	want := filterRuleLines(expected)
	got := filterRuleLines(actual)
	return len(want) != 0 && slices.Equal(want, got)
}

func filterRuleLines(rules string) []string {
	var result []string
	for line := range strings.SplitSeq(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) <= 3 || fields[0] != "-A" || len(fields)%2 != 0 {
			result = append(result, strings.Join(fields, " "))
			continue
		}
		var options []string
		for i := 2; i < len(fields); i += 2 {
			option, value := fields[i], fields[i+1]
			switch {
			case option == "--reject-with" && value == "icmp-port-unreachable":
				continue
			case option == "-m" && value == "tcp" && strings.Contains(line, "-p tcp "):
				continue
			case option == "--ctstate":
				states := strings.Split(value, ",")
				slices.Sort(states)
				value = strings.Join(states, ",")
			case option == "-d" || option == "-s":
				if addr, err := netip.ParseAddr(value); err == nil {
					value = netip.PrefixFrom(addr, addr.BitLen()).String()
				}
			}
			options = append(options, option+" "+value)
		}
		slices.Sort(options)
		result = append(result, strings.Join(fields[:2], " ")+" "+strings.Join(options, " "))
	}
	return result
}
