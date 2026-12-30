# Coraza Proxy-WASM Inline Bridge for `mtawaf ext-proc`

Upstream `coraza-proxy-wasm` logs matched CRS rule IDs and anomaly scores to Envoy stderr, rather than passing them to downstream HTTP filters.

If you want **100% inline, zero-log-lag CRS PL2–PL4 disambiguation** inside `mtawaf ext-proc`, apply this ~15-line bridge in `coraza-proxy-wasm` (`wasmplugin/plugin.go`) and order Envoy's `wasm` filter **before** `ext_proc` (see `docs/envoy-gateway-ext-proc.yaml`).

## 1. Go Patch (`wasmplugin/plugin.go`)

Right after `ctx.tx.ProcessRequestHeaders()` (and `ProcessRequestBody()` if body inspection is enabled), export the transaction summary into internal request headers using `ReplaceHttpRequestHeader` so any client-supplied header is overwritten:

```go
func exportCorazaHeaders(tx types.Transaction) {
	matched := tx.MatchedRules()
	if len(matched) == 0 {
		// Always clear spoofed client headers even when nothing matched
		_ = proxywasm.RemoveHttpRequestHeader("x-coraza-score")
		_ = proxywasm.RemoveHttpRequestHeader("x-coraza-rules")
		_ = proxywasm.RemoveHttpRequestHeader("x-coraza-pl")
		_ = proxywasm.RemoveHttpRequestHeader("x-coraza-tags")
		return
	}
	ruleIDs := make([]string, 0, len(matched))
	pls := make([]string, 0, len(matched))
	tags := make([]string, 0, len(matched))
	score := 0
	for _, mr := range matched {
		ruleIDs = append(ruleIDs, strconv.Itoa(mr.Rule().ID()))
		score += mr.Rule().Severity().Int() // or read tx.Variables().TX().Get("anomaly_score")
		for _, tag := range mr.Rule().Tags() {
			tags = append(tags, tag)
			if strings.HasPrefix(tag, "paranoia-level/") {
				pls = append(pls, strings.TrimPrefix(tag, "paranoia-level/"))
			}
		}
	}
	_ = proxywasm.ReplaceHttpRequestHeader("x-coraza-score", strconv.Itoa(score))
	_ = proxywasm.ReplaceHttpRequestHeader("x-coraza-rules", strings.Join(ruleIDs, ","))
	_ = proxywasm.ReplaceHttpRequestHeader("x-coraza-pl", strings.Join(pls, ","))
	_ = proxywasm.ReplaceHttpRequestHeader("x-coraza-tags", strings.Join(tags, ","))
}
```

## 2. Anti-Spoofing Guarantees

1. **Coraza overwrites or removes `x-coraza-*` on every request** before `ext_proc` sees it.
2. **`mtawaf ext-proc` always strips `x-coraza-*` and any client-supplied `x-risk-action`** via `HeaderMutation.remove_headers` before the request is forwarded to your upstream application.
3. If you prefer **zero custom Coraza WASM fork**, keep stock `coraza-proxy-wasm` and either:
   - Run `mtawaf ext-proc` standalone (Engines 1 Burst Abuse, Engine 2 UEBA, and Engine 3 Payload ML all run natively on Envoy headers, POST bodies, response status, and response size), or
   - Pass `--coraza-victorialogs-url http://victorialogs.<ns>.svc:9428` as an optional Coraza-only warning feeder.
