package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

var (
	nextHandle int64
	wafStore   sync.Map
)

type evalResult struct {
	TotalScore int      `json:"total_score"`
	PL1Score   int      `json:"pl1_score"`
	MaxPL      int      `json:"max_pl"`
	Rules      [][3]int `json:"rules,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Vars       []string `json:"vars,omitempty"`
	Data       []string `json:"data,omitempty"`
	BodyErrors []string `json:"body_errors,omitempty"`
	Error      string   `json:"error,omitempty"`
}

func buildDirectives(maxPL int, extraPre string, extraPost string) string {
	if maxPL < 1 {
		maxPL = 1
	} else if maxPL > 4 {
		maxPL = 4
	}
	var sb strings.Builder
	sb.WriteString("SecRuleEngine DetectionOnly\n")
	sb.WriteString("SecRequestBodyAccess On\n")
	sb.WriteString("SecRequestBodyLimit 8388608\n")
	sb.WriteString("SecRequestBodyInMemoryLimit 8388608\n")
	sb.WriteString("SecRequestBodyLimitAction ProcessPartial\n")
	sb.WriteString("SecResponseBodyAccess Off\n")
	sb.WriteString("SecDebugLogLevel 0\n")
	sb.WriteString("SecAuditEngine Off\n")
	sb.WriteString("SecArgumentSeparator &\n")
	sb.WriteString("SecCookieFormat 0\n")
	sb.WriteString(`SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:application(?:/soap\+|/)|text/)xml" "id:10201,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=XML"` + "\n")
	sb.WriteString(`SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:10202,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON"` + "\n")
	sb.WriteString(`SecRule REQUEST_HEADERS:Content-Type "@rx ^application/[a-z0-9.-]+[+]json" "id:10203,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON"` + "\n")
	fmt.Fprintf(&sb, `SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"`+"\n", maxPL)
	fmt.Fprintf(&sb, `SecAction "id:900001,phase:1,pass,t:none,nolog,setvar:tx.detection_paranoia_level=%d"`+"\n", maxPL)
	sb.WriteString(`SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=100000,setvar:tx.outbound_anomaly_score_threshold=100000"` + "\n")
	sb.WriteString(`SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'"` + "\n")
	sb.WriteString(`SecAction "id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/cloudevents+json| |application/cloudevents-batch+json| |text/plain| |application/graphql| |image/svg+xml|'"` + "\n")
	if strings.TrimSpace(extraPre) != "" {
		sb.WriteString(extraPre)
		if !strings.HasSuffix(extraPre, "\n") {
			sb.WriteByte('\n')
		}
	}
	sb.WriteString("Include @crs-setup.conf.example\n")
	sb.WriteString("Include @owasp_crs/*.conf\n")
	sb.WriteString("SecRuleRemoveById 950000-959999\n")
	if strings.TrimSpace(extraPost) != "" {
		sb.WriteString(extraPost)
		if !strings.HasSuffix(extraPost, "\n") {
			sb.WriteByte('\n')
		}
	}
	sb.WriteString(`SecRule REQBODY_ERROR "!@eq 0" "id:10211,phase:2,pass,log,t:none,msg:'reqbody_error:%{REQBODY_ERROR_MSG}',severity:'CRITICAL'"` + "\n")
	sb.WriteString(`SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:10212,phase:2,pass,log,t:none,msg:'multipart_strict_error',severity:'CRITICAL'"` + "\n")
	return sb.String()
}

func ruleParanoia(r types.MatchedRule) int {
	maxPL := 1
	for _, tag := range r.Rule().Tags() {
		if strings.HasPrefix(tag, "paranoia-level/") {
			if n, err := strconv.Atoi(strings.TrimPrefix(tag, "paranoia-level/")); err == nil && n > maxPL {
				maxPL = n
			}
		}
	}
	return maxPL
}

func isDetectionRule(r types.MatchedRule) bool {
	id := r.Rule().ID()
	if id < 910000 || id >= 949000 {
		return false
	}
	if r.Message() == "" {
		return false
	}
	sev := r.Rule().Severity()
	return sev == types.RuleSeverityCritical || sev == types.RuleSeverityError || sev == types.RuleSeverityWarning || sev == types.RuleSeverityNotice
}

func severityScore(r types.MatchedRule) int {
	switch r.Rule().Severity() {
	case types.RuleSeverityCritical:
		return 5
	case types.RuleSeverityError:
		return 4
	case types.RuleSeverityWarning:
		return 3
	case types.RuleSeverityNotice:
		return 2
	default:
		return 0
	}
}

//export coraza_waf_new
func coraza_waf_new(maxParanoia C.int, extraPre *C.char, extraPost *C.char, errOut **C.char) C.longlong {
	pre := ""
	post := ""
	if extraPre != nil {
		pre = C.GoString(extraPre)
	}
	if extraPost != nil {
		post = C.GoString(extraPost)
	}
	cfg := coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(buildDirectives(int(maxParanoia), pre, post))
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		if errOut != nil {
			*errOut = C.CString(err.Error())
		}
		return 0
	}
	h := atomic.AddInt64(&nextHandle, 1)
	wafStore.Store(h, waf)
	return C.longlong(h)
}

//export coraza_waf_free
func coraza_waf_free(handle C.longlong) {
	wafStore.Delete(int64(handle))
}

//export coraza_str_free
func coraza_str_free(ptr *C.char) {
	if ptr != nil {
		C.free(unsafe.Pointer(ptr))
	}
}

//export coraza_waf_eval
func coraza_waf_eval(
	handle C.longlong,
	clientIP *C.char,
	method *C.char,
	uri *C.char,
	headersJSON *C.char,
	bodyPtr *C.char,
	bodyLen C.int,
) *C.char {
	var res evalResult
	rawWaf, ok := wafStore.Load(int64(handle))
	if !ok {
		res.Error = "invalid_waf_handle"
		b, _ := json.Marshal(res)
		return C.CString(string(b))
	}
	waf := rawWaf.(coraza.WAF)
	tx := waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	ip := "127.0.0.1"
	if clientIP != nil {
		if s := C.GoString(clientIP); s != "" {
			ip = s
		}
	}
	m := "GET"
	if method != nil {
		if s := C.GoString(method); s != "" {
			m = s
		}
	}
	u := "/"
	if uri != nil {
		if s := C.GoString(uri); s != "" {
			u = s
		}
	}

	tx.ProcessConnection(ip, 0, "127.0.0.1", 443)
	tx.ProcessURI(u, m, "HTTP/1.1")

	if headersJSON != nil {
		rawHdrs := C.GoString(headersJSON)
		if rawHdrs != "" && rawHdrs != "[]" {
			var pairs [][]string
			if err := json.Unmarshal([]byte(rawHdrs), &pairs); err == nil {
				for _, kv := range pairs {
					if len(kv) == 2 {
						tx.AddRequestHeader(kv[0], kv[1])
					}
				}
			} else {
				res.Error = "bad_headers_json"
			}
		}
	}

	tx.ProcessRequestHeaders()
	if bodyPtr != nil && bodyLen > 0 {
		bodyBytes := C.GoBytes(unsafe.Pointer(bodyPtr), bodyLen)
		if _, _, err := tx.WriteRequestBody(bodyBytes); err != nil && res.Error == "" {
			res.Error = err.Error()
		}
	}
	if _, err := tx.ProcessRequestBody(); err != nil && res.Error == "" {
		res.Error = err.Error()
	}

	seenRule := make(map[int]struct{}, 8)
	seenTag := make(map[string]struct{}, 8)
	seenVar := make(map[string]struct{}, 8)
	seenData := make(map[string]struct{}, 8)

	for _, mr := range tx.MatchedRules() {
		rid := mr.Rule().ID()
		if rid == 10211 || rid == 10212 {
			msg := mr.Message()
			if msg == "" {
				msg = fmt.Sprintf("body_error_%d", rid)
			}
			if len(res.BodyErrors) < 4 {
				res.BodyErrors = append(res.BodyErrors, msg)
			}
			continue
		}
		if !isDetectionRule(mr) {
			continue
		}
		pl := ruleParanoia(mr)
		sev := severityScore(mr)
		if _, exists := seenRule[rid]; !exists {
			seenRule[rid] = struct{}{}
			res.Rules = append(res.Rules, [3]int{rid, pl, sev})
			res.TotalScore += sev
			if pl <= 1 {
				res.PL1Score += sev
			}
			if pl > res.MaxPL {
				res.MaxPL = pl
			}
		}
		for _, tag := range mr.Rule().Tags() {
			if len(res.Tags) >= 16 {
				break
			}
			if _, ok := seenTag[tag]; !ok {
				seenTag[tag] = struct{}{}
				res.Tags = append(res.Tags, tag)
			}
		}
		for _, md := range mr.MatchedDatas() {
			v := md.Variable().Name()
			if md.Key() != "" {
				v = v + ":" + md.Key()
			}
			if v != "" && len(res.Vars) < 16 {
				if _, ok := seenVar[v]; !ok {
					seenVar[v] = struct{}{}
					res.Vars = append(res.Vars, v)
				}
			}
			d := md.Value()
			if len(d) > 160 {
				d = d[:160]
			}
			if d != "" && len(res.Data) < 8 {
				if _, ok := seenData[d]; !ok {
					seenData[d] = struct{}{}
					res.Data = append(res.Data, d)
				}
			}
		}
	}

	out, _ := json.Marshal(res)
	return C.CString(string(out))
}

func main() {}
