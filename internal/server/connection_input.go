package server

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/izenadns/izena-connector-interface/connector"
)

type ProviderConfiguration struct {
	Provider string
	Settings map[string]string
	Secrets  map[string]string
}

func validConnectionName(name string) bool {
	return name != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= maxServerNameLength &&
		!strings.ContainsAny(name, "\r\n\x00")
}

func validateProviderConfiguration(provider connector.Provider, config ProviderConfiguration, editing bool) (ProviderConfiguration, error) {
	result := ProviderConfiguration{
		Provider: config.Provider, Settings: make(map[string]string), Secrets: make(map[string]string),
	}
	for _, field := range provider.Describe().ConnectionFields {
		input, output := config.Settings, result.Settings
		if field.Secret {
			input, output = config.Secrets, result.Secrets
		}
		value, present := input[field.Key]
		if !present {
			continue
		}
		if editing && (!field.Editable || value == "" && (field.Required || field.ClearLabel == "")) ||
			field.MaxLength > 0 && len(value) > field.MaxLength ||
			!utf8.ValidString(value) || strings.ContainsRune(value, 0) ||
			!field.Multiline && strings.ContainsAny(value, "\r\n") {
			return ProviderConfiguration{}, ErrServerInput
		}
		output[field.Key] = value
	}
	if len(result.Settings) != len(config.Settings) || len(result.Secrets) != len(config.Secrets) {
		return ProviderConfiguration{}, ErrServerInput
	}
	if !editing {
		for _, field := range provider.Describe().ConnectionFields {
			if field.Secret {
				if field.Required && result.Secrets[field.Key] == "" {
					return ProviderConfiguration{}, ErrServerInput
				}
				continue
			}
			if _, present := result.Settings[field.Key]; !present && !field.WriteOnly && field.Default != "" {
				result.Settings[field.Key] = field.Default
			}
			if field.Required && strings.TrimSpace(result.Settings[field.Key]) == "" {
				return ProviderConfiguration{}, ErrServerInput
			}
		}
	}
	return result, nil
}

func preparedSettings(ctx context.Context, provider connector.Provider, settings map[string]string) (connector.PreparedSettings, error) {
	prepared, err := provider.PrepareSettings(ctx, settings)
	if err != nil || prepared.TargetKey == "" || prepared.Settings == nil {
		return connector.PreparedSettings{}, ErrServerInput
	}
	return prepared, nil
}
