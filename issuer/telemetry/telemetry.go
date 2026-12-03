package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	prombridge "go.opentelemetry.io/contrib/bridges/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	serviceNamespace    = "auth"
	defaultExportMillis = 60_000
)

// Provider holds configured OTel shutdown hooks, Prometheus registry, and scrape handler.
type Provider struct {
	Registry       *prometheus.Registry
	Resource       *resource.Resource
	MetricsHandler http.Handler
	Metrics        *Metrics
	shutdown       func(context.Context) error
}

// Shutdown flushes and closes configured OTel providers.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil || p.shutdown == nil {
		return nil
	}
	return p.shutdown(ctx)
}

// RegisterPoolMetrics registers pgxpool saturation metrics on the provider's registry.
func (p *Provider) RegisterPoolMetrics(pool *pgxpool.Pool) {
	if p == nil || p.Registry == nil || pool == nil {
		return
	}
	p.Registry.MustRegister(newPoolCollector(pool))
}

// ParseLogLevel validates LOG_LEVEL ("debug", "info", "warn", "error"; empty -> info).
func ParseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid LOG_LEVEL %q: must be debug, info, warn, or error", raw)
	}
}

// NewLogger returns a JSON slog.Logger aligned with Plat5's log schema:
// timestamp (RFC3339Millis UTC), lowercase level, message, and automatic
// trace_id/span_id injection from ctx.
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	if w == nil {
		w = os.Stdout
	}
	base := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) > 0 {
				return a
			}
			switch a.Key {
			case slog.TimeKey:
				a.Key = "timestamp"
				if t, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.StringValue(t.UTC().Format("2006-01-02T15:04:05.000Z"))
				}
			case slog.MessageKey:
				a.Key = "message"
			case slog.LevelKey:
				if lv, ok := a.Value.Any().(slog.Level); ok {
					a.Value = slog.StringValue(strings.ToLower(lv.String()))
				} else {
					a.Value = slog.StringValue(strings.ToLower(a.Value.String()))
				}
			}
			return a
		},
	})
	return slog.New(&traceHandler{next: base})
}

type traceHandler struct {
	next slog.Handler
}

func (h *traceHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *traceHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		var hasTrace, hasSpan bool
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "trace_id" {
				hasTrace = true
			} else if a.Key == "span_id" {
				hasSpan = true
			}
			return !hasTrace || !hasSpan
		})
		if !hasTrace || !hasSpan {
			r = r.Clone()
			if !hasTrace {
				r.AddAttrs(slog.String("trace_id", sc.TraceID().String()))
			}
			if !hasSpan {
				r.AddAttrs(slog.String("span_id", sc.SpanID().String()))
			}
		}
	}
	return h.next.Handle(ctx, r)
}

func (h *traceHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceHandler{next: h.next.WithAttrs(attrs)}
}

func (h *traceHandler) WithGroup(name string) slog.Handler {
	return &traceHandler{next: h.next.WithGroup(name)}
}

type otelSettings struct {
	sdkDisabled          bool
	tracesExporters      []string
	metricsExporters     []string
	tracesEndpoint       string
	metricsEndpoint      string
	samplerRatio         float64
	metricExportInterval time.Duration
}

func parseOTELSettings(getenv func(string) string) (otelSettings, error) {
	var s otelSettings
	s.samplerRatio = 1.0
	s.metricExportInterval = defaultExportMillis * time.Millisecond

	switch strings.ToLower(strings.TrimSpace(getenv("OTEL_SDK_DISABLED"))) {
	case "", "false":
	case "true":
		s.sdkDisabled = true
	default:
		return s, fmt.Errorf("invalid OTEL_SDK_DISABLED %q: want true or false", getenv("OTEL_SDK_DISABLED"))
	}

	var err error
	if s.tracesExporters, err = parseExporterList(getenv, "OTEL_TRACES_EXPORTER", []string{"otlp", "none"}); err != nil {
		return s, err
	}
	if s.metricsExporters, err = parseExporterList(getenv, "OTEL_METRICS_EXPORTER", []string{"otlp", "prometheus", "none"}); err != nil {
		return s, err
	}
	for _, key := range []string{
		"OTEL_EXPORTER_OTLP_PROTOCOL",
		"OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
		"OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
	} {
		if v := strings.ToLower(strings.TrimSpace(getenv(key))); v != "" && v != "http/protobuf" {
			return s, fmt.Errorf("invalid %s %q: only http/protobuf is supported", key, getenv(key))
		}
	}

	baseEndpoint, err := parseEndpoint(getenv, "OTEL_EXPORTER_OTLP_ENDPOINT")
	if err != nil {
		return s, err
	}
	tracesEndpoint, err := parseEndpoint(getenv, "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
	if err != nil {
		return s, err
	}
	metricsEndpoint, err := parseEndpoint(getenv, "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")
	if err != nil {
		return s, err
	}
	if tracesEndpoint != "" {
		s.tracesEndpoint = tracesEndpoint
	} else if baseEndpoint != "" {
		s.tracesEndpoint = strings.TrimRight(baseEndpoint, "/") + "/v1/traces"
	}
	if metricsEndpoint != "" {
		s.metricsEndpoint = metricsEndpoint
	} else if baseEndpoint != "" {
		s.metricsEndpoint = strings.TrimRight(baseEndpoint, "/") + "/v1/metrics"
	}

	if raw := strings.TrimSpace(getenv("OTEL_TRACES_SAMPLER_RATIO")); raw != "" {
		ratio, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 || ratio > 1 {
			return s, fmt.Errorf("invalid OTEL_TRACES_SAMPLER_RATIO %q: want a finite number between 0 and 1", raw)
		}
		s.samplerRatio = ratio
	}
	if raw := strings.TrimSpace(getenv("OTEL_METRIC_EXPORT_INTERVAL")); raw != "" {
		ms, err := strconv.Atoi(raw)
		if err != nil || ms <= 0 {
			return s, fmt.Errorf("invalid OTEL_METRIC_EXPORT_INTERVAL %q: want a positive integer in milliseconds", raw)
		}
		s.metricExportInterval = time.Duration(ms) * time.Millisecond
	}
	if raw := strings.TrimSpace(getenv("OTEL_RESOURCE_ATTRIBUTES")); raw != "" {
		for _, pair := range strings.Split(raw, ",") {
			k, _, ok := strings.Cut(pair, "=")
			if !ok || strings.TrimSpace(k) == "" {
				return s, fmt.Errorf("invalid OTEL_RESOURCE_ATTRIBUTES %q: want comma-separated key=value entries", raw)
			}
		}
	}
	return s, nil
}

func parseExporterList(getenv func(string) string, key string, allowed []string) ([]string, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil, nil
	}
	allow := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		allow[a] = true
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p == "" {
			continue
		}
		if !allow[p] {
			return nil, fmt.Errorf("invalid %s %q: allowed values are %s", key, raw, strings.Join(allowed, ", "))
		}
		out = append(out, p)
	}
	return out, nil
}

func parseEndpoint(getenv func(string) string, key string) (string, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid %s %q: want an http:// or https:// URL", key, raw)
	}
	return raw, nil
}

func exporterHasOTLP(list []string) bool {
	if len(list) == 0 {
		return true
	}
	for _, e := range list {
		if e == "otlp" {
			return true
		}
	}
	return false
}

func serviceInstanceID(getenv func(string) string, serviceName string) string {
	if h := strings.TrimSpace(getenv("HOSTNAME")); h != "" {
		return h
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return fmt.Sprintf("%s-%d", serviceName, os.Getpid())
}

// BuildResource builds the OTel Resource with service defaults placed BEFORE
// WithFromEnv() so OTEL_SERVICE_NAME (e.g. "operator-auth") and
// OTEL_RESOURCE_ATTRIBUTES take precedence.
func BuildResource(ctx context.Context, serviceName, version string) (*resource.Resource, error) {
	if version == "" {
		version = "dev"
	}
	defaults := resource.NewSchemaless(
		semconv.ServiceName(serviceName),
		semconv.ServiceNamespace(serviceNamespace),
		semconv.ServiceVersion(version),
		semconv.ServiceInstanceID(serviceInstanceID(os.Getenv, serviceName)),
		attribute.String("deployment.environment", "development"),
	)
	fromEnv, err := resource.New(ctx, resource.WithFromEnv())
	if err != nil {
		return nil, err
	}
	return resource.Merge(defaults, fromEnv)
}

// Init configures OpenTelemetry tracing/metrics and exposes Prometheus metrics.
func Init(ctx context.Context, serviceName, version string) (*Provider, error) {
	settings, err := parseOTELSettings(os.Getenv)
	if err != nil {
		return nil, err
	}

	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	metrics := NewMetrics(reg)

	if settings.sdkDisabled {
		return &Provider{
			Registry:       reg,
			MetricsHandler: promhttp.HandlerFor(reg, promhttp.HandlerOpts{}),
			Metrics:        metrics,
		}, nil
	}

	res, err := BuildResource(ctx, serviceName, version)
	if err != nil {
		return nil, err
	}

	var shutdowns []func(context.Context) error
	cleanup := func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, fn := range shutdowns {
			_ = fn(cctx)
		}
	}

	sampler := sdktrace.ParentBased(sdktrace.TraceIDRatioBased(settings.samplerRatio))
	traceOpts := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sampler),
	}
	if settings.tracesEndpoint != "" && exporterHasOTLP(settings.tracesExporters) {
		exp, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(settings.tracesEndpoint))
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("init OTLP trace exporter: %w", err)
		}
		traceOpts = append(traceOpts, sdktrace.WithBatcher(exp))
	}
	tp := sdktrace.NewTracerProvider(traceOpts...)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	shutdowns = append(shutdowns, tp.Shutdown)

	metricOpts := []metric.Option{metric.WithResource(res)}
	if settings.metricsEndpoint != "" && exporterHasOTLP(settings.metricsExporters) {
		exp, err := otlpmetrichttp.New(ctx, otlpmetrichttp.WithEndpointURL(settings.metricsEndpoint))
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("init OTLP metric exporter: %w", err)
		}
		metricOpts = append(metricOpts, metric.WithReader(
			metric.NewPeriodicReader(
				exp,
				metric.WithInterval(settings.metricExportInterval),
				metric.WithProducer(prombridge.NewMetricProducer(prombridge.WithGatherer(reg))),
			),
		))
	}
	mp := metric.NewMeterProvider(metricOpts...)
	otel.SetMeterProvider(mp)
	shutdowns = append(shutdowns, mp.Shutdown)

	return &Provider{
		Registry:       reg,
		Resource:       res,
		MetricsHandler: promhttp.HandlerFor(reg, promhttp.HandlerOpts{}),
		Metrics:        metrics,
		shutdown: func(shCtx context.Context) error {
			var errs []error
			for _, fn := range shutdowns {
				if err := fn(shCtx); err != nil {
					errs = append(errs, err)
				}
			}
			return errors.Join(errs...)
		},
	}, nil
}
