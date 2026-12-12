package core

import (
	"context"
	"time"
)

type ProvenanceKind string

const (
	ProvTFShasums       ProvenanceKind = "tf_shasums"
	ProvTFShasumsSig    ProvenanceKind = "tf_shasums_sig"
	ProvTFSigningKey    ProvenanceKind = "tf_signing_key"
	ProvNPMVersion      ProvenanceKind = "npm_packument_version"
	ProvNPMRegistryKeys ProvenanceKind = "npm_registry_keys"
	ProvRawChecksum     ProvenanceKind = "raw_checksum"
	ProvRawSignature    ProvenanceKind = "raw_signature"
	ProvRawPublisherKey ProvenanceKind = "raw_publisher_key"
	ProvGoSumDBLookup   ProvenanceKind = "go_sumdb_lookup"
	ProvGoSumDBKey      ProvenanceKind = "go_sumdb_key"
	// ProvTFModuleSource is the JSON record of where a Terraform module archive came from (tfmodule.Source).
	ProvTFModuleSource ProvenanceKind = "tf_module_source"
	ProvHelmIndexEntry  ProvenanceKind = "helm_index_entry"
	ProvHelmKeyring     ProvenanceKind = "helm_keyring"
)

func (k ProvenanceKind) Valid() bool {
	switch k {
	case ProvTFShasums, ProvTFShasumsSig, ProvTFSigningKey, ProvNPMVersion, ProvNPMRegistryKeys,
		ProvRawChecksum, ProvRawSignature, ProvRawPublisherKey, ProvGoSumDBLookup, ProvGoSumDBKey, ProvTFModuleSource:
		return true
	case ProvHelmIndexEntry, ProvHelmKeyring:
		return true
	}
	return false
}

// Provenance describes one stored verification blob of a version.
type Provenance struct {
	VersionID ID
	Kind      ProvenanceKind
	Name      string // file path for per-file kinds, else empty
	Digest    Digest
	Size      int64
	SourceURL string
	FetchedAt time.Time
}

// ProvenanceInput is material to store; Data goes to the blob store.
type ProvenanceInput struct {
	Kind      ProvenanceKind
	Name      string
	SourceURL string
	Data      []byte
}

// ProvenanceRecorder persists verification material captured at ingest. Format
// adapters call it only after the material verified.
type ProvenanceRecorder interface {
	RecordProvenance(ctx context.Context, versionID ID, in ...ProvenanceInput) error
}
