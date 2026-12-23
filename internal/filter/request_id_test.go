// Copyright © 2026 Datum Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

package filter

import (
	"errors"
	"net/http"
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/envoyproxy/envoy/contrib/golang/common/go/api"

	"coraza-waf/internal/config"
	"coraza-waf/internal/logging"
)

const testRequestID = "f851b427-ff97-4ccd-a994-77df6987aa35"

type silentLogger struct{ logging.Logger }

func (silentLogger) Info(string, ...any) {}

type localReply struct {
	status  int
	headers map[string][]string
}

type replyRecorder struct {
	api.FilterCallbackHandler
	replies []localReply
}

type decoderRecorder struct {
	api.DecoderFilterCallbacks
	*replyRecorder
}

type encoderRecorder struct {
	api.EncoderFilterCallbacks
	*replyRecorder
}

func (r *replyRecorder) DecoderFilterCallbacks() api.DecoderFilterCallbacks {
	return decoderRecorder{replyRecorder: r}
}

func (r *replyRecorder) EncoderFilterCallbacks() api.EncoderFilterCallbacks {
	return encoderRecorder{replyRecorder: r}
}

func (r *replyRecorder) record(status int, headers map[string][]string) {
	r.replies = append(r.replies, localReply{status: status, headers: headers})
}

func (d decoderRecorder) SendLocalReply(status int, _ string, headers map[string][]string, _ int64, _ string) {
	d.record(status, headers)
}

func (e encoderRecorder) SendLocalReply(status int, _ string, headers map[string][]string, _ int64, _ string) {
	e.record(status, headers)
}

func TestBlockedResponseCarriesRequestID(t *testing.T) {
	for _, phase := range []phase{PhaseRequestHeader, PhaseRequestBody, PhaseResponseHeader, PhaseResponseBody} {
		for requestID, want := range map[string]string{
			testRequestID: testRequestID,
			"<unknown>":   "",
		} {
			t.Run(phase.String()+"/"+requestID, func(t *testing.T) {
				recorder := &replyRecorder{}
				f := &Filter{Callbacks: recorder, requestId: requestID}

				f.handleInterruption(silentLogger{}, phase, &types.Interruption{RuleID: 101, Action: "deny", Status: http.StatusForbidden})

				if len(recorder.replies) != 1 {
					t.Fatalf("expected one local reply, got %d", len(recorder.replies))
				}
				reply := recorder.replies[0]
				if reply.status != http.StatusForbidden {
					t.Errorf("expected status 403, got %d", reply.status)
				}
				var got string
				if values := reply.headers["x-request-id"]; len(values) > 0 {
					got = values[0]
				}
				if got != want {
					t.Errorf("expected x-request-id %q, got %q", want, got)
				}
			})
		}
	}
}

type quietEnvoy struct{}

func (quietEnvoy) Log(api.LogType, string) {}

func (quietEnvoy) LogLevel() api.LogType { return api.Critical }

type requestHeaders struct {
	api.RequestHeaderMap
	host string
}

func (h requestHeaders) Host() string { return h.host }

func (h requestHeaders) Get(key string) (string, bool) {
	if key == "x-request-id" {
		return testRequestID, true
	}
	return "", false
}

type streamAddresses struct {
	api.StreamInfo
	remote, local string
}

func (s streamAddresses) DownstreamRemoteAddress() string { return s.remote }

func (s streamAddresses) DownstreamLocalAddress() string { return s.local }

type addressedRecorder struct {
	*replyRecorder
	addresses streamAddresses
}

func (r addressedRecorder) StreamInfo() api.StreamInfo { return r.addresses }

type brokenBodyTransaction struct {
	types.Transaction
	writeErr, processErr error
}

func (brokenBodyTransaction) IsRuleEngineOff() bool { return false }

func (brokenBodyTransaction) IsRequestBodyAccessible() bool { return true }

func (b brokenBodyTransaction) WriteRequestBody([]byte) (*types.Interruption, int, error) {
	return nil, 0, b.writeErr
}

func (b brokenBodyTransaction) ProcessRequestBody() (*types.Interruption, error) {
	return nil, b.processErr
}

type requestBody struct{ api.BufferInstance }

func (requestBody) Len() int { return 4 }

func (requestBody) Bytes() []byte { return []byte("body") }

func TestErrorReplyCarriesRequestID(t *testing.T) {
	api.SetCommonCAPI(quietEnvoy{})
	logging.Init(logging.FormatText)

	const goodAddress = "192.0.2.1:443"
	directives := func(rules string) config.Configuration {
		return config.Configuration{
			DefaultDirective: "waf",
			Directives:       config.WafDirectives{"waf": {SimpleDirectives: []string{rules}}},
			WafInstanceRefs:  map[string]string{"waf": rules},
		}
	}
	headers := func(host string) func(*Filter) api.StatusType {
		return func(f *Filter) api.StatusType { return f.DecodeHeaders(requestHeaders{host: host}, true) }
	}
	body := func(tx types.Transaction, interrupted bool) func(*Filter) api.StatusType {
		return func(f *Filter) api.StatusType {
			f.requestId, f.tx, f.wasInterrupted = testRequestID, tx, interrupted
			return f.DecodeData(requestBody{}, true)
		}
	}
	failure := errors.New("broken")

	for name, tt := range map[string]struct {
		config        config.Configuration
		remote, local string
		run           func(*Filter) api.StatusType
		wantStatus    int
	}{
		"empty host":             {run: headers(""), wantStatus: http.StatusForbidden},
		"malformed host":         {config: directives("SecRuleEngine On"), run: headers("a:b:c"), wantStatus: http.StatusBadRequest},
		"non-numeric host port":  {config: directives("SecRuleEngine On"), run: headers("example.com:http"), wantStatus: http.StatusBadRequest},
		"missing directive":      {run: headers("example.com"), wantStatus: http.StatusForbidden},
		"rules that do not load": {config: directives("NotADirective"), run: headers("example.com"), wantStatus: http.StatusInternalServerError},
		"bad remote address":     {config: directives("SecRuleEngine On"), remote: "nowhere", run: headers("example.com"), wantStatus: http.StatusBadRequest},
		"bad local address":      {config: directives("SecRuleEngine On"), local: "nowhere", run: headers("example.com"), wantStatus: http.StatusBadRequest},
		"already interrupted":    {run: body(nil, true), wantStatus: http.StatusForbidden},
		"body write error":       {run: body(brokenBodyTransaction{writeErr: failure}, false), wantStatus: http.StatusInternalServerError},
		"body processing error":  {run: body(brokenBodyTransaction{processErr: failure}, false), wantStatus: http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			addresses := streamAddresses{remote: goodAddress, local: goodAddress}
			if tt.remote != "" {
				addresses.remote = tt.remote
			}
			if tt.local != "" {
				addresses.local = tt.local
			}
			recorder := addressedRecorder{replyRecorder: &replyRecorder{}, addresses: addresses}
			f := &Filter{Callbacks: recorder, Config: tt.config}

			if got := tt.run(f); got != api.LocalReply {
				t.Errorf("expected a local reply, got status %v", got)
			}
			if len(recorder.replies) == 0 {
				t.Fatal("expected a local reply to be sent")
			}
			if got := recorder.replies[0].status; got != tt.wantStatus {
				t.Errorf("expected status %d, got %d", tt.wantStatus, got)
			}
			for _, reply := range recorder.replies {
				if values := reply.headers["x-request-id"]; len(values) != 1 || values[0] != testRequestID {
					t.Errorf("expected x-request-id %q, got %q", testRequestID, values)
				}
			}
		})
	}
}
