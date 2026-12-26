package config

import "time"

const (
	EnvUpstreamHTTPTimeout             = "IZENA_UPSTREAM_HTTP_TIMEOUT"
	EnvUpstreamHTTPMaxIdleConns        = "IZENA_UPSTREAM_HTTP_MAX_IDLE_CONNS"
	EnvUpstreamHTTPMaxIdleConnsPerHost = "IZENA_UPSTREAM_HTTP_MAX_IDLE_CONNS_PER_HOST"
)

type UpstreamHTTPConfig struct {
	Timeout             time.Duration `json:"timeout"`
	MaxIdleConns        int           `json:"max_idle_conns"`
	MaxIdleConnsPerHost int           `json:"max_idle_conns_per_host"`
}

func loadUpstreamHTTP(get lookupEnv) (UpstreamHTTPConfig, error) {
	timeout, err := duration(get, EnvUpstreamHTTPTimeout, 10*time.Second, time.Second, 10*time.Minute)
	if err != nil {
		return UpstreamHTTPConfig{}, err
	}
	idle, err := integer(get, EnvUpstreamHTTPMaxIdleConns, 100, 0, 10000)
	if err != nil {
		return UpstreamHTTPConfig{}, err
	}
	idlePerHost, err := integer(get, EnvUpstreamHTTPMaxIdleConnsPerHost, 10, 0, 1000)
	if err != nil {
		return UpstreamHTTPConfig{}, err
	}
	return UpstreamHTTPConfig{Timeout: timeout, MaxIdleConns: int(idle), MaxIdleConnsPerHost: int(idlePerHost)}, nil
}
