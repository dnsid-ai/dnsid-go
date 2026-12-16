package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/internal/jsonutil"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// LoadDeploymentFile parses a shared deployment document. It reads no other
// source and accepts only non-secret key-source settings, never credentials. Durations
// use Go duration strings. Scalar zero values remain absent during Merge.
func LoadDeploymentFile(path string) (Loaded, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- The application selects its deployment document.
	if err != nil {
		return Loaded{}, dnsid.NewParseError("dnsid: reading deployment file", err)
	}
	return loadDeployment(data)
}

// LoadDocument validates a decoded JSON object using the same rules as
// LoadDeploymentFile. The optional source label is only used in errors.
// Check for duplicate members when decoding, before building the map.
func LoadDocument(document map[string]any, source ...string) (Loaded, error) {
	if len(source) > 1 {
		return Loaded{}, dnsid.NewArgumentError("dnsid: expected at most one deployment source label", nil)
	}
	data, err := json.Marshal(document)
	if err != nil {
		return Loaded{}, dnsid.NewArgumentError("dnsid: invalid deployment JSON", err)
	}
	loaded, err := loadDeployment(data)
	if err != nil && len(source) == 1 && source[0] != "" {
		return Loaded{}, fmt.Errorf("%s: %w", source[0], err)
	}
	return loaded, err
}

func loadDeployment(data []byte) (Loaded, error) {
	var file struct {
		Dnsid struct {
			Identity *struct {
				Domain          string             `json:"domain"`
				GovernanceID    string             `json:"governanceId"`
				StatusURL       string             `json:"statusUrl"`
				LogRef          string             `json:"logRef"`
				EntityKeyURL    string             `json:"entityKeyUrl"`
				KeyURL          string             `json:"keyUrl"`
				PublishProfile  string             `json:"publishProfile"`
				CapabilitiesURL string             `json:"capabilitiesUrl"`
				MaxKeyAge       dnsid.KeyAge       `json:"maxKeyAge"`
				PolicyFlags     []dnsid.PolicyFlag `json:"policyFlags"`
			} `json:"identity"`
			Verification struct {
				DNSSECMode          dnsid.DNSSECMode `json:"dnssecMode"`
				StatusCheckInterval string           `json:"statusCheckInterval"`
				TrustedEntities     []struct {
					GovernanceID         string   `json:"governanceId"`
					EntityKeyThumbprints []string `json:"entityKeyThumbprints"`
				} `json:"trustedEntities"`
			} `json:"verification"`
			Transport struct {
				DNSServer           string   `json:"dnsServer"`
				CABundlePath        string   `json:"caBundlePath"`
				PrivateAddressHosts []string `json:"privateAddressHosts"`
			} `json:"transport"`
		} `json:"dnsid"`
		LogTrust *struct {
			Discovery *bool                   `json:"discovery"`
			Managed   *bool                   `json:"managed"`
			Profiles  []c2sptlog.TrustProfile `json:"profiles"`
			PolicyURL string                  `json:"policyUrl"`
		} `json:"logTrust"`
		Registry struct {
			RegistryURL string            `json:"registryUrl"`
			API         dnsid.RegistryAPI `json:"api"`
		} `json:"registry"`
		Foundry   FoundryConfig `json:"foundry"`
		KeySource KeySource     `json:"keySource"`
	}
	object, err := decodeDeployment(data, &file)
	if err != nil {
		return Loaded{}, err
	}
	l := Loaded{KeySource: file.KeySource, Registry: Registry{RegistryURL: file.Registry.RegistryURL, API: file.Registry.API}, Foundry: file.Foundry}
	if err := l.Registry.API.Validate(); err != nil {
		return Loaded{}, err
	}
	for _, value := range []*string{&l.KeySource.Provider, &l.KeySource.KeyRef, &l.KeySource.CliDirectory, &l.KeySource.KeyStorePath, &l.KeySource.EntityKeyPath, &l.Foundry.OrganizationID, &l.Foundry.GovernanceID} {
		if strings.TrimSpace(*value) == "" {
			*value = ""
		}
	}
	dnsidMembers, _ := object["dnsid"].(map[string]any)
	identityMembers, _ := dnsidMembers["identity"].(map[string]any)
	if i := file.Dnsid.Identity; i != nil && len(identityMembers) > 0 {
		l.Dnsid.Identity = &dnsid.IdentityConfig{Domain: i.Domain, GovernanceID: i.GovernanceID, StatusURL: i.StatusURL, LogRef: i.LogRef, EntityKeyURL: i.EntityKeyURL, KeyURL: i.KeyURL, PublishProfile: i.PublishProfile, CapabilitiesURL: i.CapabilitiesURL, MaxKeyAge: i.MaxKeyAge, PolicyFlags: i.PolicyFlags}
	}
	v := file.Dnsid.Verification
	l.Dnsid.Verification.DNSSECMode = v.DNSSECMode
	if v.StatusCheckInterval != "" {
		duration, err := time.ParseDuration(v.StatusCheckInterval)
		if err != nil {
			return Loaded{}, dnsid.NewArgumentError("dnsid: invalid statusCheckInterval", err)
		}
		l.Dnsid.Verification.StatusCheckInterval = duration
	}
	if v.TrustedEntities != nil {
		l.Dnsid.Verification.TrustedEntities = make([]dnsid.TrustedEntity, 0, len(v.TrustedEntities))
		for _, e := range v.TrustedEntities {
			l.Dnsid.Verification.TrustedEntities = append(l.Dnsid.Verification.TrustedEntities, dnsid.TrustedEntity{GovernanceID: e.GovernanceID, EntityKeyThumbprints: e.EntityKeyThumbprints})
		}
	}
	t := file.Dnsid.Transport
	l.Dnsid.Transport = dnsid.TransportConfig{DNSServer: t.DNSServer, CABundlePath: t.CABundlePath, PrivateAddressHosts: t.PrivateAddressHosts}
	if t := file.LogTrust; t != nil {
		if t.Managed != nil && !*t.Managed {
			return Loaded{}, dnsid.NewArgumentError("dnsid: omit logTrust.managed instead of setting false", nil)
		}
		if t.Discovery != nil && !*t.Discovery {
			return Loaded{}, dnsid.NewArgumentError("dnsid: omit logTrust.discovery instead of setting false", nil)
		}
		members, _ := object["logTrust"].(map[string]any)
		if _, present := members["policyUrl"]; present && strings.TrimSpace(t.PolicyURL) == "" {
			return Loaded{}, dnsid.NewArgumentError("dnsid: omit logTrust.policyUrl instead of supplying a blank URL", nil)
		}
		if t.Profiles != nil && len(t.Profiles) == 0 {
			return Loaded{}, dnsid.NewArgumentError("dnsid: omit logTrust.profiles instead of supplying an empty list", nil)
		}
		documents, _ := members["profiles"].([]any)
		for i, document := range documents {
			data, err := json.Marshal(document)
			if err != nil {
				return Loaded{}, dnsid.NewArgumentError("dnsid: invalid log trust profile", err)
			}
			profile, err := c2sptlog.ParseTrustProfile(data)
			if err != nil {
				return Loaded{}, dnsid.NewArgumentError("dnsid: invalid log trust profile", err)
			}
			t.Profiles[i] = profile
		}
		l.LogTrust = LogTrust{Discovery: t.Discovery != nil, Managed: t.Managed != nil, Profiles: t.Profiles, PolicyURL: t.PolicyURL}
		if l.LogTrust.isZero() {
			return Loaded{}, dnsid.NewArgumentError("dnsid: logTrust must select a variant", nil)
		}
	}
	return l, nil
}

// decodeDeployment rejects duplicate members, nulls, and case aliases.
func decodeDeployment(data []byte, value any) (map[string]any, error) {
	object, err := jsonutil.DecodeObject(data, true)
	if err == nil {
		err = deploymentMembers(object, reflect.TypeOf(value).Elem())
	}
	if err != nil {
		return nil, dnsid.NewArgumentError("dnsid: invalid deployment JSON", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return nil, dnsid.NewArgumentError("dnsid: invalid deployment configuration", err)
	}
	return object, nil
}

func deploymentMembers(value any, schema reflect.Type) error {
	if value == nil {
		return fmt.Errorf("null is not a configuration value")
	}
	if schema.Kind() == reflect.Pointer {
		schema = schema.Elem()
	}
	switch v := value.(type) {
	case map[string]any:
		if schema.Kind() == reflect.Map && schema.Key().Kind() == reflect.String {
			for _, child := range v {
				if err := deploymentMembers(child, schema.Elem()); err != nil {
					return err
				}
			}
			return nil
		}
		if schema.Kind() != reflect.Struct {
			return fmt.Errorf("unexpected object")
		}
		for name, child := range v {
			var field reflect.Type
			for i := 0; i < schema.NumField(); i++ {
				f := schema.Field(i)
				fieldName, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if fieldName == name {
					field = f.Type
					break
				}
			}
			if field == nil {
				return fmt.Errorf("unknown member %q", name)
			}
			if err := deploymentMembers(child, field); err != nil {
				return err
			}
		}
	case []any:
		if schema.Kind() != reflect.Slice {
			return fmt.Errorf("unexpected list")
		}
		for _, child := range v {
			if err := deploymentMembers(child, schema.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}
