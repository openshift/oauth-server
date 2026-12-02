package metrics

import (
	"k8s.io/component-base/metrics"
	"k8s.io/component-base/metrics/legacyregistry"
)

const (
	authSubsystem = "openshift_auth"
)

const (
	SuccessResult = "success"
	FailResult    = "failure"
	ErrorResult   = "error"
)

// Outcomes of an oauthConfig reload attempt. A refused attempt keeps the
// serving generation, the Deployment rollout owns the refused change.
const (
	ConfigReloadApplied  = "applied"
	ConfigReloadSkipped  = "skipped"
	ConfigReloadRefused  = "refused_static_change"
	ConfigReloadRejected = "rejected_invalid_config"
	ConfigReloadReadErr  = "read_error"
)

var (
	authPasswordTotal = metrics.NewCounter(
		&metrics.CounterOpts{
			Subsystem: authSubsystem,
			Name:      "password_total",
			Help:      "Counts total password authentication attempts",
		},
	)
	authFormCounter = metrics.NewCounter(
		&metrics.CounterOpts{
			Subsystem: authSubsystem,
			Name:      "form_password_count",
			Help:      "Counts form password authentication attempts",
		},
	)
	authFormCounterResult = metrics.NewCounterVec(
		&metrics.CounterOpts{
			Subsystem: authSubsystem,
			Name:      "form_password_count_result",
			Help:      "Counts form password authentication attempts by result",
		}, []string{"result"},
	)
	authBasicCounter = metrics.NewCounter(
		&metrics.CounterOpts{
			Subsystem: authSubsystem,
			Name:      "basic_password_count",
			Help:      "Counts basic password authentication attempts",
		},
	)
	authBasicCounterResult = metrics.NewCounterVec(
		&metrics.CounterOpts{
			Subsystem: authSubsystem,
			Name:      "basic_password_count_result",
			Help:      "Counts basic password authentication attempts by result",
		}, []string{"result"},
	)
	configReloadCounter = metrics.NewCounterVec(
		&metrics.CounterOpts{
			Subsystem: authSubsystem,
			Name:      "config_reload_count",
			Help:      "Counts oauthConfig reload attempts by outcome",
		}, []string{"outcome"},
	)
)

func init() {
	legacyregistry.MustRegister(authPasswordTotal)
	legacyregistry.MustRegister(authFormCounter)
	legacyregistry.MustRegister(authFormCounterResult)
	legacyregistry.MustRegister(authBasicCounter)
	legacyregistry.MustRegister(authBasicCounterResult)
	legacyregistry.MustRegister(configReloadCounter)

	for _, resultLabel := range []string{SuccessResult, FailResult, ErrorResult} {
		authBasicCounterResult.WithLabelValues(resultLabel)
		authFormCounterResult.WithLabelValues(resultLabel)
	}
	for _, outcomeLabel := range []string{
		ConfigReloadApplied, ConfigReloadSkipped, ConfigReloadRefused,
		ConfigReloadRejected, ConfigReloadReadErr,
	} {
		configReloadCounter.WithLabelValues(outcomeLabel)
	}
}

func RecordBasicPasswordAuth(result string) {
	authPasswordTotal.Inc()
	authBasicCounter.Inc()
	authBasicCounterResult.WithLabelValues(result).Inc()
}

func RecordFormPasswordAuth(result string) {
	authPasswordTotal.Inc()
	authFormCounter.Inc()
	authFormCounterResult.WithLabelValues(result).Inc()
}

func RecordConfigReload(outcome string) {
	configReloadCounter.WithLabelValues(outcome).Inc()
}
