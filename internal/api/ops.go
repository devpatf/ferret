package api

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/devpatf/ferret/internal/core"
)

type metrics struct {
	reg      *prometheus.Registry
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
	webAuthn *prometheus.CounterVec
}

func newMetrics(reg *prometheus.Registry, s *Server) *metrics {
	m := &metrics{
		reg: reg,
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "ferret", Subsystem: "http", Name: "requests_total",
			Help: "HTTP requests by route and status code."}, []string{"route", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: "ferret", Subsystem: "http", Name: "request_duration_seconds",
			Help: "HTTP request duration by route.", Buckets: prometheus.DefBuckets}, []string{"route"}),
		webAuthn: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "ferret", Subsystem: "web", Name: "auth_total",
			Help: "Web authentication attempts by method and result."}, []string{"method", "result"}),
	}
	reg.MustRegister(m.requests, m.duration, m.webAuthn)
	reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Namespace: "ferret", Name: "live_sessions", Help: "Live SSH sessions."}, func() float64 {
		if s.o.Registry == nil {
			return 0
		}
		return float64(len(s.o.Registry.List()))
	}))
	reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Namespace: "ferret", Subsystem: "audit", Name: "delivery_healthy",
		Help: "1 if all required audit sinks are within their lag budget."}, func() float64 {
		if s.o.Audit.DeliveryHealthy() {
			return 1
		}
		return 0
	}))
	return m
}

func (m *metrics) webAuth(method string, err error) {
	res := "success"
	if err != nil {
		res = "failure"
	}
	m.webAuthn.WithLabelValues(method, res).Inc()
}

func (s *Server) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		route := "spa"
		if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" && rc.RoutePattern() != "/*" {
			route = rc.RoutePattern()
		}
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		s.metrics.requests.WithLabelValues(route, strconv.Itoa(sw.status)).Inc()
		s.metrics.duration.WithLabelValues(route).Observe(time.Since(start).Seconds())
	})
}

// MetricsHandler serves the Prometheus registry (for a separate listen.metrics listener).
func (s *Server) MetricsHandler() http.Handler {
	return promhttp.HandlerFor(s.o.Metrics, promhttp.HandlerOpts{})
}

// metricsHandler serves /metrics on the main listener: not at all when a separate listen.metrics
// listener exists, else only to admins and auditors (session or token with scope "metrics").
func (s *Server) metricsHandler() http.Handler {
	if s.cfg.Listen.Metrics != "" {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeErr(w, http.StatusNotFound, CodeNotFound, "metrics are served on the metrics listener")
		})
	}
	return s.guard(access{roles: []string{core.RoleAdmin, core.RoleAuditor}, scopes: []string{ScopeMetrics}})(s.MetricsHandler())
}

// HTTP server timeouts (variables for tests).
var (
	HTTPReadHeaderTimeout = 10 * time.Second
	HTTPReadTimeout       = 60 * time.Second // whole request incl. body
	HTTPWriteTimeout      = 2 * time.Minute
	HTTPIdleTimeout       = 120 * time.Second
)

// NewHTTPServer returns the http.Server for h with Ferret's timeouts. Long-lived responses (SSE,
// WebSockets, downloads) lift the deadlines per request (see streaming, longWrite).
func NewHTTPServer(h http.Handler, errLog *log.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: HTTPReadHeaderTimeout,
		ReadTimeout:       HTTPReadTimeout,
		WriteTimeout:      HTTPWriteTimeout,
		IdleTimeout:       HTTPIdleTimeout,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          errLog,
	}
}

// streaming removes the read and write deadlines of the connection for a long-lived response (SSE,
// WebSocket). Errors (e.g. httptest recorders) are ignored.
func streaming(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
}

// longWrite removes the write deadline for a large download (the request was read completely).
func longWrite(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	dbOK := s.st.DB.PingContext(ctx) == nil
	status := http.StatusOK
	if !dbOK {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{"ready": dbOK, "db": dbOK, "audit_delivery": s.o.Audit.DeliveryHealthy()})
}
