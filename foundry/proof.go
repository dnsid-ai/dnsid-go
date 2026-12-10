//go:build dnsid_foundry

package foundry

import (
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// recordIdentity saves the assigned domain. Live registration has no separate
// nonce/proof exchange; the flow continues from the assigned identity.
func recordIdentity(doc *RecoveryDocument, response *dnsid.LiveProvisioningResponse) error {
	if response.Domain == "" {
		return nil
	}
	domain, err := dnsid.NormalizeFQDN(response.Domain)
	if err != nil {
		return failure(Integrity, doc, err)
	}
	if doc.Domain != "" && domain != doc.Domain {
		return failure(Integrity, doc, fmt.Errorf("live response changed domain"))
	}
	doc.Domain = domain
	doc.Phase = "identity-known"
	return nil
}
