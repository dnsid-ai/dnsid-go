package c2sptlog

import (
	"errors"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

func validateManagedTarget(registry dnsid.RegistryPreparedEventClient, target *dnsid.RegistryConfig) error {
	if registry == nil {
		return dnsid.NewArgumentError("dnsid: registry client is required", nil)
	}
	// A record without a target predates v2: it is v1 and resumes with the supplied v1 client.
	if *target == (dnsid.RegistryConfig{}) && registry.RegistryTarget().API == dnsid.RegistryAPIV1 {
		*target = registry.RegistryTarget()
	}
	saved := *target
	if saved.API == "" {
		saved.API = dnsid.RegistryAPIV1
	}
	if err := saved.Validate(); err != nil {
		return err
	}
	if registry.RegistryTarget() != saved {
		return dnsid.NewValidationError("dnsid: registry target differs from the saved operation", nil)
	}
	return nil
}

// managedSubmissionFailure normalizes registry and unknown transport failures.
// An unknown error after submission begins is indeterminate and may only be
// retried with the exact persisted bytes and idempotency key.
func managedSubmissionFailure(err error) (dnsid.SubmissionState, bool, bool) {
	var apiErr *dnsid.RegistryAPIError
	if errors.As(err, &apiErr) {
		return apiErr.SubmissionState(), apiErr.Transient(), apiErr.RetrySameEntry()
	}
	return dnsid.SubmissionStateIndeterminate, true, true
}

func managedSubmissionErrorCode(err error) string {
	var apiErr *dnsid.RegistryAPIError
	if errors.As(err, &apiErr) && apiErr.Code != "" {
		return apiErr.Code
	}
	return "TLOG_SUBMISSION_INDETERMINATE"
}
