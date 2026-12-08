package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func TestBuildResourceEnvOverridesDefaults(t *testing.T) {
	// Regression test: OTEL_SERVICE_NAME=operator-auth MUST win over default "auth".
	t.Setenv("OTEL_SERVICE_NAME", "operator-auth")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment=production,service.namespace=operator")

	res, err := BuildResource(context.Background(), "auth", "1.2.3")
	if err != nil {
		t.Fatalf("BuildResource: %v", err)
	}
	attrs := make(map[string]string)
	for _, kv := range res.Attributes() {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	if attrs["service.name"] != "operator-auth" {
		t.Fatalf("service.name=%q, want operator-auth (attrs=%v)", attrs["service.name"], attrs)
	}
	if attrs["service.namespace"] != "operator" {
		t.Fatalf("service.namespace=%q, want operator", attrs["service.namespace"])
	}
	if attrs["deployment.environment"] != "production" {
		t.Fatalf("deployment.environment=%q, want production", attrs["deployment.environment"])
	}
	if attrs["service.version"] != "1.2.3" {
		t.Fatalf("service.version=%q, want 1.2.3", attrs["service.version"])
	}
	if attrs["service.instance.id"] == "" {
		t.Fatal("expected non-empty service.instance.id")
	}
}

func TestStrictOTELValidationNamesVariable(t *testing.T) {
	cases := [][2]string{
		{"OTEL_SDK_DISABLED", "yes"},
		{"OTEL_TRACES_EXPORTER", "jaeger"},
		{"OTEL_METRICS_EXPORTER", "statsd"},
		{"OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"},
		{"OTEL_EXPORTER_OTLP_ENDPOINT", "localhost:4318"},
		{"OTEL_TRACES_SAMPLER_RATIO", "NaN"},
		{"OTEL_TRACES_SAMPLER_RATIO", "Inf"},
		{"OTEL_TRACES_SAMPLER_RATIO", "1.5"},
		{"OTEL_METRIC_EXPORT_INTERVAL", "0"},
		{"OTEL_RESOURCE_ATTRIBUTES", "missing_equals"},
	}
	for _, tc := range cases {
		_, err := parseOTELSettings(func(k string) string {
			if k == tc[0] {
				return tc[1]
			}
			return ""
		})
		if err == nil || !strings.Contains(err.Error(), tc[0]) {
			t.Fatalf("expected error naming %s for value %q, got %v", tc[0], tc[1], err)
		}
	}
}

func TestJSONLoggerFieldsAndTraceCorrelation(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo)

	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	ctx, span := tp.Tracer("test").Start(context.Background(), "op")
	defer span.End()

	logger.InfoContext(ctx, "hello auth", "custom", 42)

	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("decode json log: %v (raw=%s)", err, buf.String())
	}
	if line["level"] != "info" || line["message"] != "hello auth" {
		t.Fatalf("unexpected log fields: %v", line)
	}
	if _, ok := line["timestamp"].(string); !ok {
		t.Fatalf("missing timestamp: %v", line)
	}
	if line["trace_id"] != span.SpanContext().TraceID().String() {
		t.Fatalf("trace_id=%v, want %s", line["trace_id"], span.SpanContext().TraceID().String())
	}
	if line["span_id"] != span.SpanContext().SpanID().String() {
		t.Fatalf("span_id=%v, want %s", line["span_id"], span.SpanContext().SpanID().String())
	}
}

func TestMetricsExposedOnScrapeEndpoint(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	prov, err := Init(context.Background(), "auth", "test")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	prov.Metrics.ObserveHTTP("GET", "/.well-known/jwks.json", 200, 5*time.Millisecond)
	prov.Metrics.ObserveDB("get_session", 2*time.Millisecond, nil)
	prov.Metrics.RecordDecision("allow")
	prov.Metrics.RecordSuccess("password")
	prov.Metrics.RecordFailure("password", "invalid_credentials")
	prov.Metrics.RecordPasswordCode("email")
	prov.Metrics.RecordPurge("success")

	rec := httptest.NewRecorder()
	prov.MetricsHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics status=%d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`http_requests_total{method="GET",route="/.well-known/jwks.json",status_code="200"} 1`,
		`http_request_duration_seconds_count{method="GET",route="/.well-known/jwks.json",status_code="200"} 1`,
		`db_operations_total{operation="get_session",status="ok"} 1`,
		`db_operation_duration_seconds_count{operation="get_session",status="ok"} 1`,
		`auth_decisions_total{outcome="allow"} 1`,
		`auth_success_total{provider="password"} 1`,
		`auth_failures_total{provider="password",reason="invalid_credentials"} 1`,
		`auth_password_codes_total{delivery_method="email"} 1`,
		`auth_purge_total{outcome="success"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric line %q in /metrics output", want)
		}
	}
	_ = attribute.String("unused_check", "")
}

func TestNormalizeHTTPMethodAndObserveHTTPCardinalityCap(t *testing.T) {
	for _, allowed := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		if got := NormalizeHTTPMethod(allowed); got != allowed {
			t.Fatalf("NormalizeHTTPMethod(%q) = %q, want %q", allowed, got, allowed)
		}
	}
	for _, custom := range []string{"PROPFIND", "CUSTOM_METHOD_99", "TRACE", "CONNECT", "get", ""} {
		if got := NormalizeHTTPMethod(custom); got != "OTHER" {
			t.Fatalf("NormalizeHTTPMethod(%q) = %q, want OTHER", custom, got)
		}
	}

	t.Setenv("OTEL_SDK_DISABLED", "true")
	prov, err := Init(context.Background(), "auth", "test")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	prov.Metrics.ObserveHTTP("PROPFIND", "unmatched", 404, time.Millisecond)
	prov.Metrics.ObserveHTTP("CUSTOM_METHOD_99", "unmatched", 404, 2*time.Millisecond)

	rec := httptest.NewRecorder()
	prov.MetricsHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`http_requests_total{method="OTHER",route="unmatched",status_code="404"} 2`,
		`http_request_duration_seconds_count{method="OTHER",route="unmatched",status_code="404"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected metric %q in /metrics output:\n%s", want, body)
		}
	}
	for _, forbidden := range []string{"PROPFIND", "CUSTOM_METHOD_99"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("unexpected unbounded method %q leaked into /metrics output", forbidden)
		}
	}
}
