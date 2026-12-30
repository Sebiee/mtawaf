// Copyright The mtawaf contributors
// SPDX-License-Identifier: Apache-2.0

package wasmplugin

import (
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestCollectCorazaHeadersIgnoresSetupRules(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecAction "id:900110,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=100000"
		SecAction "id:10239,phase:1,pass,nolog,t:none"
	`))
	if err != nil {
		t.Fatalf("NewWAF failed: %v", err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/healthz", "GET", "HTTP/1.1")
	_ = tx.ProcessRequestHeaders()

	score, ruleIDs, pls, tags, matchedData := collectCorazaHeaders(tx.MatchedRules())
	if len(ruleIDs) != 0 || score != 0 || len(pls) != 0 || len(tags) != 0 || matchedData != "" {
		t.Fatalf("expected setup rules to be ignored, got score=%d rules=%v pls=%v tags=%v data=%q",
			score, ruleIDs, pls, tags, matchedData)
	}
}

func TestCollectCorazaHeadersExportsDetectionRule(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecAction "id:900110,phase:1,pass,nolog,t:none"
		SecRule ARGS:q "@contains select" "id:942100,phase:1,pass,log,severity:'CRITICAL',msg:'SQL Injection Attack',tag:'paranoia-level/1',tag:'attack-sqli'"
	`))
	if err != nil {
		t.Fatalf("NewWAF failed: %v", err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/search?q=select+1", "GET", "HTTP/1.1")
	_ = tx.ProcessRequestHeaders()

	score, ruleIDs, pls, _, _ := collectCorazaHeaders(tx.MatchedRules())
	if score != 5 {
		t.Fatalf("expected score=5, got %d (rules=%v)", score, ruleIDs)
	}
	if len(ruleIDs) != 1 || ruleIDs[0] != "942100" {
		t.Fatalf("expected ruleIDs=[942100], got %v", ruleIDs)
	}
	if len(pls) != 1 || pls[0] != "1" {
		t.Fatalf("expected pls=[1], got %v", pls)
	}
}
