// Copyright The mtawaf contributors
// SPDX-License-Identifier: Apache-2.0

package wasmplugin

import (
	"strconv"
	"strings"

	ctypes "github.com/corazawaf/coraza/v3/types"
	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm"
)

func severityAnomalyScore(sev ctypes.RuleSeverity) int {
	switch sev {
	case ctypes.RuleSeverityCritical:
		return 5
	case ctypes.RuleSeverityError:
		return 4
	case ctypes.RuleSeverityWarning:
		return 3
	case ctypes.RuleSeverityNotice:
		return 2
	default:
		return 0
	}
}

func sanitizeHeaderValue(s string, maxLen int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 || r < 0x20 {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}

func isSecurityRule(mr ctypes.MatchedRule) bool {
	rid := mr.Rule().ID()
	if rid <= 0 || (rid >= 900000 && rid < 910000) || rid >= 949000 || rid == 10100 {
		return false
	}
	return strings.TrimSpace(mr.Message()) != ""
}

func collectCorazaHeaders(matched []ctypes.MatchedRule) (score int, ruleIDs, pls, tags []string, matchedData string) {
	seenRules := make(map[int]struct{}, len(matched))
	seenPL := make(map[string]struct{}, 4)
	seenTags := make(map[string]struct{}, 8)
	ruleIDs = make([]string, 0, len(matched))
	pls = make([]string, 0, 4)
	tags = make([]string, 0, 8)

	for _, mr := range matched {
		if !isSecurityRule(mr) {
			continue
		}
		r := mr.Rule()
		rid := r.ID()
		if _, ok := seenRules[rid]; !ok {
			seenRules[rid] = struct{}{}
			ruleIDs = append(ruleIDs, strconv.Itoa(rid))
		}
		if rid >= 910000 && rid < 949000 {
			score += severityAnomalyScore(r.Severity())
		}
		for _, tag := range r.Tags() {
			if strings.HasPrefix(tag, "paranoia-level/") {
				pl := strings.TrimPrefix(tag, "paranoia-level/")
				if _, ok := seenPL[pl]; !ok {
					seenPL[pl] = struct{}{}
					pls = append(pls, pl)
				}
			}
			if _, ok := seenTags[tag]; !ok && len(tags) < 12 {
				seenTags[tag] = struct{}{}
				tags = append(tags, tag)
			}
		}
		if matchedData == "" {
			for _, md := range mr.MatchedDatas() {
				if v := strings.TrimSpace(md.Value()); v != "" {
					matchedData = sanitizeHeaderValue(v, 256)
					break
				}
			}
		}
	}

	if len(ruleIDs) > 0 && score == 0 {
		score = len(ruleIDs) * 5
	}
	return score, ruleIDs, pls, tags, matchedData
}

func clearCorazaHeaders() {
	_ = proxywasm.RemoveHttpRequestHeader("x-coraza-score")
	_ = proxywasm.RemoveHttpRequestHeader("x-coraza-rules")
	_ = proxywasm.RemoveHttpRequestHeader("x-coraza-pl")
	_ = proxywasm.RemoveHttpRequestHeader("x-coraza-tags")
	_ = proxywasm.RemoveHttpRequestHeader("x-coraza-blocked")
	_ = proxywasm.RemoveHttpRequestHeader("x-coraza-matched-data")
}

func exportCorazaHeaders(tx ctypes.Transaction) {
	score, ruleIDs, pls, tags, matchedData := collectCorazaHeaders(tx.MatchedRules())
	if len(ruleIDs) == 0 {
		clearCorazaHeaders()
		return
	}

	_ = proxywasm.ReplaceHttpRequestHeader("x-coraza-score", strconv.Itoa(score))
	_ = proxywasm.ReplaceHttpRequestHeader("x-coraza-rules", strings.Join(ruleIDs, ","))
	if len(pls) > 0 {
		_ = proxywasm.ReplaceHttpRequestHeader("x-coraza-pl", strings.Join(pls, ","))
	} else {
		_ = proxywasm.RemoveHttpRequestHeader("x-coraza-pl")
	}
	if len(tags) > 0 {
		_ = proxywasm.ReplaceHttpRequestHeader("x-coraza-tags", sanitizeHeaderValue(strings.Join(tags, ","), 256))
	} else {
		_ = proxywasm.RemoveHttpRequestHeader("x-coraza-tags")
	}
	if matchedData != "" {
		_ = proxywasm.ReplaceHttpRequestHeader("x-coraza-matched-data", matchedData)
	} else {
		_ = proxywasm.RemoveHttpRequestHeader("x-coraza-matched-data")
	}
	_ = proxywasm.RemoveHttpRequestHeader("x-coraza-blocked")
}
