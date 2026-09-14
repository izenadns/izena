package dns

import "context"

// lockMutation orders authorization and the PowerDNS write with zone
// creation, deletion and grant changes. An opaque zone ID can be reused.
func (s *Service) lockMutation(ctx context.Context, mutate func(context.Context) error) error {
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	return s.locker.Lock(ctx, mutate)
}

func runMutation[T any](ctx context.Context, s *Service, mutate func(context.Context) (T, error)) (T, error) {
	var result T
	err := s.lockMutation(ctx, func(ctx context.Context) error {
		var err error
		result, err = mutate(ctx)
		return err
	})
	return result, err
}
