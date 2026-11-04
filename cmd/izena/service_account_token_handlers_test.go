package main

import (
	"testing"

	"github.com/izenadns/izena/internal/serviceaccount"
)

func TestInvalidGlobalTokenInputReturnsBadRequest(t *testing.T) {
	body := handlerProblem(t, globalTokenCreateError(serviceaccount.ErrInvalidAPIToken))
	if body.Status != 400 || body.Code != "invalid_api_token" {
		t.Fatalf("problem = %+v", body)
	}
}
