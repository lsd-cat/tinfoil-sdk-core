// Package verifier is the Tinfoil attestation verifier (verifier/SPEC.md)
// through the Dafny core (docs/verifier.md): the trust material and the policy
// as JSON (SPEC 3.9) to the core's VerifyJson (or LoadTrust once and VerifyWithTrust) over the native object, the
// Outcome back to native values. Every decision about the document, the quote
// and the policy is the core's; this package converts and returns errors.
package verifier

import (
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Sigstore"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Std_Wrappers"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Verifier"
	_dafny "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/dafny"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/internal/native"
)

var crypto = native.Native{}

// Config is the config identity of SPEC 5.8.3 (config profile).
type Config struct {
	Name           string
	Digest         []byte
	EndorsementRef string
	SigningKeyHint string
	RegistryId     string
	ApprovalTime   int64
}

// Code is the code or runtime artifact (5.8.3).
type Code struct {
	Repo        string
	Tag         string
	Commit      string
	SubjectName string
}

// Item is one crypto_material item as sent (5.6.4).
type Item struct {
	ID     string
	Format string
	Data   string
}

// Result is what a verified document proves (SPEC 5.8): the platform, the
// artifact and its digest, the config identity and the verified container
// digests (config profile), the code and enclave registers (an unfixed code
// register empty), the items, the channel keys and the expiry (seconds since the epoch).
type Result struct {
	Platform           string
	CodeDigest         []byte
	Code               Code
	Config             *Config
	Containers         [][]byte
	Items              []Item
	CodeMeasurement    [][]byte
	EnclaveMeasurement [][]byte
	TLSKeyFingerprint  []byte
	HPKEKey            []byte
	Expiry             int64
}

// Error is a failed verification; Code is a code of verifier/SPEC.md section 6,
// Cause the nested Sigstore code under PROVENANCE_BUNDLE (6.1.3, "" none) and Error() is "<CODE>: <detail>".
type Error struct {
	Code   string
	Detail string
	Cause  string
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func bytesOf(s _dafny.Sequence) [][]byte {
	out := make([][]byte, s.Cardinality())
	for i := range out {
		out[i] = _dafny.ToByteArray(s.Select(uint32(i)).(_dafny.Sequence))
	}
	return out
}

func text(s _dafny.Sequence) string { return s.VerbatimString(false) }

// fault is the core's VerFault as an *Error: the message is its FaultString.
func fault(f Verifier.VerFault) error {
	e := &Error{Code: text(Verifier.Companion_Default___.CodeString(f.Dtor_code())), Detail: text(f.Dtor_message())}
	if f.Dtor_cause().Is_Some() {
		e.Cause = text(Sigstore.Companion_Default___.CodeString(f.Dtor_cause().Dtor_value().(Sigstore.SigCode)))
		e.Detail = e.Cause + ": " + e.Detail
	}
	return e
}

func result(o Verifier.Outcome) *Result {
	a := o.Dtor_code()
	r := &Result{
		Platform:           text(o.Dtor_platform()),
		CodeDigest:         _dafny.ToByteArray(a.Dtor_digest()),
		Code:               Code{text(a.Dtor_repo()), text(a.Dtor_tag()), text(a.Dtor_commit()), text(a.Dtor_subjectName())},
		Containers:         bytesOf(o.Dtor_containers()),
		CodeMeasurement:    bytesOf(o.Dtor_codeMeasurement()),
		EnclaveMeasurement: bytesOf(o.Dtor_enclaveMeasurement()),
		TLSKeyFingerprint:  _dafny.ToByteArray(o.Dtor_tlsKey()),
		HPKEKey:            _dafny.ToByteArray(o.Dtor_hpkeKey()),
		Expiry:             o.Dtor_expiry().Int64(),
	}
	if o.Dtor_config().Is_Some() {
		c := o.Dtor_config().Dtor_value().(Verifier.ConfigId)
		r.Config = &Config{text(c.Dtor_name()), _dafny.ToByteArray(c.Dtor_digest()), text(c.Dtor_endorsementRef()), text(c.Dtor_signingKeyHint()), text(c.Dtor_registryId()), c.Dtor_approvalTime().Int64()}
	}
	items := o.Dtor_items()
	for i := uint32(0); i < items.Cardinality(); i++ {
		it := items.Select(i).(Verifier.Item)
		r.Items = append(r.Items, Item{text(it.Dtor_id()), text(it.Dtor_format()), text(it.Dtor_data())})
	}
	return r
}

// VerifyAttestation verifies a Tinfoil v3 attestation document (exact JSON
// bytes) fetched under the caller's 32-byte nonce, against trust and policy
// (the JSON objects of SPEC 3.9), at now seconds since the epoch (SPEC 3.7).
// The error is an *Error.
func VerifyAttestation(document, nonce, trust, policy []byte, now int64) (*Result, error) {
	return outcome(Verifier.Companion_Default___.VerifyJson(crypto, _dafny.SeqOfBytes(document), _dafny.SeqOfBytes(nonce), _dafny.SeqOfBytes(trust), _dafny.SeqOfBytes(policy), _dafny.IntOfInt64(now)))
}

func outcome(res Std_Wrappers.Result) (*Result, error) {
	if res.Is_Failure() {
		return nil, fault(res.Dtor_error().(Verifier.VerFault))
	}
	return result(res.Dtor_value().(Verifier.Outcome)), nil
}

// Trust is trust material the core has read and derived once (SPEC 3.9.4), for many VerifyWithTrust calls.
type Trust struct{ trust Verifier.LoadedTrust }

// LoadTrust reads and derives the trust material (the JSON object of SPEC 3.9.2) once; the error is an *Error.
func LoadTrust(trust []byte) (*Trust, error) {
	c := Verifier.Companion_Default___.LoadTrust(crypto, _dafny.SeqOfBytes(trust))
	if c.Is_Err() {
		return nil, fault(c.Dtor_fault())
	}
	return &Trust{c.Dtor_value().(Verifier.LoadedTrust)}, nil
}

// VerifyWithTrust is VerifyAttestation over a trust loaded once by LoadTrust (the core's VerifyWithTrust, SPEC 3.9.5).
func VerifyWithTrust(document, nonce []byte, trust *Trust, policy []byte, now int64) (*Result, error) {
	return outcome(Verifier.Companion_Default___.VerifyWithTrust(crypto, _dafny.SeqOfBytes(document), _dafny.SeqOfBytes(nonce), trust.trust, _dafny.SeqOfBytes(policy), _dafny.IntOfInt64(now)))
}

// Stage runs one tinfoil-conformance stage over the core (its RunStage): the
// verified facts as "name=value;...", or an *Error. For the harness; nonce nil is none.
func Stage(stage string, document, nonce, trust, policy []byte, now int64) (string, error) {
	n := Std_Wrappers.Companion_Option_.Create_None_()
	if nonce != nil {
		n = Std_Wrappers.Companion_Option_.Create_Some_(_dafny.SeqOfBytes(nonce))
	}
	res := Verifier.Companion_Default___.RunStage(crypto, _dafny.UnicodeSeqOfUtf8Bytes(stage), _dafny.SeqOfBytes(document), n, _dafny.SeqOfBytes(trust), _dafny.SeqOfBytes(policy), _dafny.IntOfInt64(now))
	if res.Is_Failure() {
		return "", fault(res.Dtor_error().(Verifier.VerFault))
	}
	return text(res.Dtor_value().(_dafny.Sequence)), nil
}
