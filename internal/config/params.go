package config

const (
	EnvDatabaseURL                       = "IZENA_DATABASE_URL"
	EnvPublicURL                         = "IZENA_PUBLIC_URL"
	EnvEncryptionKeyFile                 = "IZENA_ENCRYPTION_KEY_FILE"
	EnvHTTPAddr                          = "IZENA_HTTP_ADDR"
	EnvTrustedProxyCIDRs                 = "IZENA_TRUSTED_PROXY_CIDRS"
	EnvShutdownTimeout                   = "IZENA_SHUTDOWN_TIMEOUT"
	EnvHTTPReadHeaderTimeout             = "IZENA_HTTP_READ_HEADER_TIMEOUT"
	EnvHTTPReadTimeout                   = "IZENA_HTTP_READ_TIMEOUT"
	EnvHTTPWriteTimeout                  = "IZENA_HTTP_WRITE_TIMEOUT" //nolint:gosec // this is a configuration key, not a credential
	EnvHTTPIdleTimeout                   = "IZENA_HTTP_IDLE_TIMEOUT"
	EnvMaxRequestBodyBytes               = "IZENA_MAX_REQUEST_BODY_BYTES"
	EnvDatabaseMaxConns                  = "IZENA_DATABASE_MAX_CONNS"
	EnvDatabaseMinConns                  = "IZENA_DATABASE_MIN_CONNS"
	EnvDatabaseConnMaxLifetime           = "IZENA_DATABASE_CONN_MAX_LIFETIME"
	EnvDatabaseConnMaxIdleTime           = "IZENA_DATABASE_CONN_MAX_IDLE_TIME"
	EnvDatabaseStartupTimeout            = "IZENA_DATABASE_STARTUP_TIMEOUT"
	EnvDatabaseQueryTimeout              = "IZENA_DATABASE_QUERY_TIMEOUT"
	EnvSessionIdleTimeout                = "IZENA_SESSION_IDLE_TIMEOUT"
	EnvSessionAbsoluteTimeout            = "IZENA_SESSION_ABSOLUTE_TIMEOUT"
	EnvLoginStateTimeout                 = "IZENA_LOGIN_STATE_TIMEOUT"
	EnvPasswordMinLength                 = "IZENA_PASSWORD_MIN_LENGTH"
	EnvPasswordMaxLength                 = "IZENA_PASSWORD_MAX_LENGTH"
	EnvBootstrapAdminEmail               = "IZENA_BOOTSTRAP_ADMIN_EMAIL"
	EnvBootstrapAdminDisplayName         = "IZENA_BOOTSTRAP_ADMIN_DISPLAY_NAME"
	EnvBootstrapAdminPasswordFile        = "IZENA_BOOTSTRAP_ADMIN_PASSWORD_FILE" //nolint:gosec // this is a configuration key, not a credential
	EnvBootstrapEnvironmentName          = "IZENA_BOOTSTRAP_ENVIRONMENT_NAME"
	EnvBootstrapServiceAccountName       = "IZENA_BOOTSTRAP_SERVICE_ACCOUNT_NAME"
	EnvBootstrapServiceAccountSecretFile = "IZENA_BOOTSTRAP_SERVICE_ACCOUNT_SECRET_FILE" //nolint:gosec // configuration key, not a credential
	EnvUpstreamHTTPTimeout               = "IZENA_UPSTREAM_HTTP_TIMEOUT"
	EnvDNSProviderLimits                 = "IZENA_DNS_PROVIDER_LIMITS"
	EnvDNSHealthTimeout                  = "IZENA_DNS_HEALTH_TIMEOUT"
	EnvDNSMutationTimeout                = "IZENA_DNS_MUTATION_TIMEOUT"
	EnvUpstreamHTTPMaxIdleConns          = "IZENA_UPSTREAM_HTTP_MAX_IDLE_CONNS"
	EnvUpstreamHTTPMaxIdleConnsPerHost   = "IZENA_UPSTREAM_HTTP_MAX_IDLE_CONNS_PER_HOST"
	EnvLogLevel                          = "IZENA_LOG_LEVEL"
	EnvLogFormat                         = "IZENA_LOG_FORMAT"
	EnvLogSource                         = "IZENA_LOG_SOURCE"
	EnvDevMode                           = "IZENA_DEV_MODE"
	EnvIdentityProvidersFile             = "IZENA_IDENTITY_PROVIDERS_FILE"
	EnvAuthMethodOrder                   = "IZENA_AUTH_METHOD_ORDER"
)

// Standard OpenTelemetry variables that Izena validates. The SDK reads these
// and the remaining OTEL_EXPORTER_OTLP_* variables directly.
const (
	EnvOTELSDKDisabled                   = "OTEL_SDK_DISABLED"
	EnvOTELExporterOTLPEndpoint          = "OTEL_EXPORTER_OTLP_ENDPOINT"
	EnvOTELExporterOTLPProtocol          = "OTEL_EXPORTER_OTLP_PROTOCOL"
	EnvOTELExporterOTLPTimeout           = "OTEL_EXPORTER_OTLP_TIMEOUT"
	EnvOTELExporterOTLPInsecure          = "OTEL_EXPORTER_OTLP_INSECURE"
	EnvOTELExporterOTLPCertificate       = "OTEL_EXPORTER_OTLP_CERTIFICATE"
	EnvOTELExporterOTLPClientCertificate = "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE"
	EnvOTELExporterOTLPClientKey         = "OTEL_EXPORTER_OTLP_CLIENT_KEY"

	EnvOTELTracesExporter        = "OTEL_TRACES_EXPORTER"
	EnvOTELTracesSampler         = "OTEL_TRACES_SAMPLER"
	EnvOTELTracesSamplerArg      = "OTEL_TRACES_SAMPLER_ARG"
	EnvOTELBSPScheduleDelay      = "OTEL_BSP_SCHEDULE_DELAY"
	EnvOTELBSPExportTimeout      = "OTEL_BSP_EXPORT_TIMEOUT"
	EnvOTELBSPMaxQueueSize       = "OTEL_BSP_MAX_QUEUE_SIZE"
	EnvOTELBSPMaxExportBatchSize = "OTEL_BSP_MAX_EXPORT_BATCH_SIZE"
	otlpTracesPrefix             = "OTEL_EXPORTER_OTLP_TRACES_"

	EnvOTELMetricsExporter        = "OTEL_METRICS_EXPORTER"
	EnvOTELMetricExportInterval   = "OTEL_METRIC_EXPORT_INTERVAL"
	otlpMetricsPrefix             = "OTEL_EXPORTER_OTLP_METRICS_"
	EnvOTELExporterPrometheusHost = "OTEL_EXPORTER_PROMETHEUS_HOST"
	EnvOTELExporterPrometheusPort = "OTEL_EXPORTER_PROMETHEUS_PORT"

	EnvOTELLogsExporter           = "OTEL_LOGS_EXPORTER"
	EnvOTELBLRPScheduleDelay      = "OTEL_BLRP_SCHEDULE_DELAY"
	EnvOTELBLRPExportTimeout      = "OTEL_BLRP_EXPORT_TIMEOUT"
	EnvOTELBLRPMaxQueueSize       = "OTEL_BLRP_MAX_QUEUE_SIZE"
	EnvOTELBLRPMaxExportBatchSize = "OTEL_BLRP_MAX_EXPORT_BATCH_SIZE"
	otlpLogsPrefix                = "OTEL_EXPORTER_OTLP_LOGS_"
)
