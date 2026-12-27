package main

import (
	"testing"

	"github.com/izenadns/izena/internal/api"
)

func TestCensusFailureIsUnavailable(t *testing.T) {
	_, err := (apiHandler{}).GetEnvironmentCensus(t.Context(), api.GetEnvironmentCensusRequestObject{})
	body := handlerProblem(t, err)
	if body.Status != 503 || body.Code != "census_service_unavailable" {
		t.Fatalf("problem = %+v", body)
	}
}
