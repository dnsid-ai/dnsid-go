package c2sptlog

import (
	"errors"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

func validateManagedTarget(registry dnsid.RegistryPreparedEventClient, saved *dnsid.RegistryConfig) error {
	if registry == nil {
		return dnsid.NewArgumentError("dnsid: registry client is required", nil)
	}
	target := *saved
	if target.API == "" {
		target.API = dnsid.RegistryAPIV1
	}
	if target.API == dnsid.RegistryAPIV1 && target.RegistryURL == "" {
		target.RegistryURL = registry.RegistryTarget().RegistryURL
	}
	if err := target.Validate(); err != nil {
		return err
	}
	if registry.RegistryTarget() != target {
		return dnsid.NewValidationError("dnsid: registry target differs from the saved operation", nil)
	}
	*saved = target
	return nil
}

// managedSubmissionFailure normalizes registry and unknown transport failures.
// An unknown error after submission begins is indeterminate and may only be
// followed through the adapter with the exact persisted bytes and operation key.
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
