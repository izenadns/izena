package httpserver

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/izenadns/izena/internal/requestcontext"
)

// RequestBudget starts the API work clock before authentication and lock waits.
// Cleanup shares the original response deadline instead of restarting the clock.
func RequestBudget(next http.Handler, writeTimeout time.Duration) http.Handler {
	if writeTimeout <= 0 {
		return next
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v1" && !strings.HasPrefix(request.URL.Path, "/api/v1/") {
			next.ServeHTTP(writer, request)
			return
		}
		// Leave one second to encode/send the response. Nine seconds normally
		// cover recovery, audit persistence and lock/connection cleanup. Short
		// configurations divide their usable time between work and cleanup.
		usable := writeTimeout - time.Second
		reserve := min(9*time.Second, usable/2)
		responseDeadline := time.Now().Add(usable)
		ctx, cancel := requestcontext.WithDeadline(request.Context(), responseDeadline, responseDeadline.Add(-reserve))
		// Cancellation alone does not interrupt net/http request-body reads.
		// Only shorten the socket read deadline when work expires, preserving
		// an earlier ReadTimeout. Stop/join the callback before returning so it
		// cannot change a later keep-alive request's connection deadline.
		readStopped := make(chan struct{})
		stopRead := context.AfterFunc(ctx, func() {
			_ = http.NewResponseController(writer).SetReadDeadline(time.Now())
			close(readStopped)
		})
		defer func() {
			if !stopRead() {
				<-readStopped
			}
			cancel()
		}()
		next.ServeHTTP(writer, request.WithContext(ctx))
	})
}
