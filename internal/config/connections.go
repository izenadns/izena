package config

type resourceConfig struct {
	UpstreamHTTP UpstreamHTTPConfig `json:"upstream_http"`
	DNS          DNSConfig          `json:"dns"`
}

var loadResources = func(get lookupEnv) (resourceConfig, error) {
	upstream, err := loadUpstreamHTTP(get)
	if err != nil {
		return resourceConfig{}, err
	}
	dns, err := loadDNS(get)
	return resourceConfig{UpstreamHTTP: upstream, DNS: dns}, err
}
