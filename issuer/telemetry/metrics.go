package telemetry

import (
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

// NormalizeHTTPMethod restricts HTTP method labels and span names to a fixed
// allowlist so arbitrary client-supplied methods cannot cause unbounded
// Prometheus or OpenTelemetry cardinality.
func NormalizeHTTPMethod(method string) string {
	switch method {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

// Metrics exposes all documented HTTP, DB, and auth_* Prometheus instruments.
type Metrics struct {
	HTTPRequests      *prometheus.CounterVec
	HTTPDuration      *prometheus.HistogramVec
	DBOperations      *prometheus.CounterVec
	DBDuration        *prometheus.HistogramVec
	AuthDecisions     *prometheus.CounterVec
	AuthSuccess       *prometheus.CounterVec
	AuthFailures      *prometheus.CounterVec
	AuthPasswordCodes *prometheus.CounterVec
	AuthPurge         *prometheus.CounterVec
}

// NewMetrics constructs and registers all auth Prometheus collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		HTTPRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total HTTP requests served by the auth issuer.",
		}, []string{"method", "route", "status_code"}),
		HTTPDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "HTTP request latency in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"method", "route", "status_code"}),
		DBOperations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "db_operations_total",
			Help: "Total PostgreSQL operations executed by the auth service.",
		}, []string{"operation", "status"}),
		DBDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "db_operation_duration_seconds",
			Help:    "PostgreSQL operation latency in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"operation", "status"}),
		AuthDecisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "auth_decisions_total",
			Help: "Total authorization and token decisions.",
		}, []string{"outcome"}),
		AuthSuccess: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "auth_success_total",
			Help: "Total successful authentications by provider.",
		}, []string{"provider"}),
		AuthFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "auth_failures_total",
			Help: "Total authentication and token failures by provider and reason.",
		}, []string{"provider", "reason"}),
		AuthPasswordCodes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "auth_password_codes_total",
			Help: "Total verification codes dispatched by delivery method.",
		}, []string{"delivery_method"}),
		AuthPurge: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "auth_purge_total",
			Help: "Total expired-row purge runs by outcome.",
		}, []string{"outcome"}),
	}
	if reg != nil {
		reg.MustRegister(
			m.HTTPRequests,
			m.HTTPDuration,
			m.DBOperations,
			m.DBDuration,
			m.AuthDecisions,
			m.AuthSuccess,
			m.AuthFailures,
			m.AuthPasswordCodes,
			m.AuthPurge,
		)
	}
	return m
}

// ObserveHTTP records HTTP request count and duration using a normalized method label.
func (m *Metrics) ObserveHTTP(method, route string, status int, d time.Duration) {
	if m == nil {
		return
	}
	method = NormalizeHTTPMethod(method)
	code := strconv.Itoa(status)
	m.HTTPRequests.WithLabelValues(method, route, code).Inc()
	m.HTTPDuration.WithLabelValues(method, route, code).Observe(d.Seconds())
}

// ObserveDB records a PostgreSQL operation count and duration.
func (m *Metrics) ObserveDB(operation string, d time.Duration, err error) {
	if m == nil {
		return
	}
	status := "ok"
	if err != nil {
		status = "error"
	}
	m.DBOperations.WithLabelValues(operation, status).Inc()
	m.DBDuration.WithLabelValues(operation, status).Observe(d.Seconds())
}

// RecordDecision records an auth_decisions_total counter ("allow" or "deny").
func (m *Metrics) RecordDecision(outcome string) {
	if m == nil {
		return
	}
	m.AuthDecisions.WithLabelValues(outcome).Inc()
}

// RecordSuccess records an auth_success_total counter.
func (m *Metrics) RecordSuccess(provider string) {
	if m == nil {
		return
	}
	m.AuthSuccess.WithLabelValues(provider).Inc()
}

// RecordFailure records an auth_failures_total counter.
func (m *Metrics) RecordFailure(provider, reason string) {
	if m == nil {
		return
	}
	m.AuthFailures.WithLabelValues(provider, reason).Inc()
}

// RecordPasswordCode records an auth_password_codes_total counter ("email" or "log").
func (m *Metrics) RecordPasswordCode(deliveryMethod string) {
	if m == nil {
		return
	}
	m.AuthPasswordCodes.WithLabelValues(deliveryMethod).Inc()
}

// RecordPurge records an auth_purge_total counter ("success" or "error").
func (m *Metrics) RecordPurge(outcome string) {
	if m == nil {
		return
	}
	m.AuthPurge.WithLabelValues(outcome).Inc()
}

type poolCollector struct {
	pool            *pgxpool.Pool
	acquired        *prometheus.Desc
	idle            *prometheus.Desc
	total           *prometheus.Desc
	maxConns        *prometheus.Desc
	emptyAcquires   *prometheus.Desc
	acquireDuration *prometheus.Desc
}

func newPoolCollector(pool *pgxpool.Pool) prometheus.Collector {
	return &poolCollector{
		pool:            pool,
		acquired:        prometheus.NewDesc("pgxpool_acquired_conns", "Currently acquired connections in pgxpool.", nil, nil),
		idle:            prometheus.NewDesc("pgxpool_idle_conns", "Currently idle connections in pgxpool.", nil, nil),
		total:           prometheus.NewDesc("pgxpool_total_conns", "Total open connections in pgxpool.", nil, nil),
		maxConns:        prometheus.NewDesc("pgxpool_max_conns", "Configured maximum connections in pgxpool.", nil, nil),
		emptyAcquires:   prometheus.NewDesc("pgxpool_empty_acquire_total", "Total acquires that waited on an empty pool.", nil, nil),
		acquireDuration: prometheus.NewDesc("pgxpool_acquire_duration_seconds_total", "Cumulative time spent acquiring connections from pgxpool.", nil, nil),
	}
}

func (c *poolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.acquired
	ch <- c.idle
	ch <- c.total
	ch <- c.maxConns
	ch <- c.emptyAcquires
	ch <- c.acquireDuration
}

func (c *poolCollector) Collect(ch chan<- prometheus.Metric) {
	st := c.pool.Stat()
	ch <- prometheus.MustNewConstMetric(c.acquired, prometheus.GaugeValue, float64(st.AcquiredConns()))
	ch <- prometheus.MustNewConstMetric(c.idle, prometheus.GaugeValue, float64(st.IdleConns()))
	ch <- prometheus.MustNewConstMetric(c.total, prometheus.GaugeValue, float64(st.TotalConns()))
	ch <- prometheus.MustNewConstMetric(c.maxConns, prometheus.GaugeValue, float64(st.MaxConns()))
	ch <- prometheus.MustNewConstMetric(c.emptyAcquires, prometheus.CounterValue, float64(st.EmptyAcquireCount()))
	ch <- prometheus.MustNewConstMetric(c.acquireDuration, prometheus.CounterValue, st.AcquireDuration().Seconds())
}
