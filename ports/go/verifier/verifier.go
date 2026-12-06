// Package verifier is the Tinfoil attestation verifier (verifier/SPEC.md)
// through the Dafny core (docs/verifier.md): the trust material and the policy
// as JSON (SPEC 3.9) to the core's VerifyJson over the native object, the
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

// Code is an artifact of 5.8.3: the code or runtime artifact, or the platform artifact.
type Code struct {
	Repo        string
	Tag         string
	Commit      string
	SubjectName string
	Digest      []byte
}

// Item is one crypto_material item as sent (5.6.4).
type Item struct {
	ID     string
	Format string
	Data   string
}

// Result is what a verified document proves (SPEC 5.8): the platform, the
// artifact and its digest, the platform artifact, the config identity and the verified container
// digests (config profile), the code and enclave registers (an unfixed code
// register empty), the items, the channel keys and the expiry (seconds since the epoch).
type Result struct {
	Platform           string
	CodeDigest         []byte
	Code               Code
	PlatformArtifact   Code
	Config             *Config
	Containers         [][]byte
	Items              []Item
	CodeMeasurement    [][]byte
	EnclaveMeasurement [][]byte
	TLSKeyFingerprint  []byte
	HPKEKey            []byte
	Expiry             int64
}

// Partial is what the layers before a rejection established (SPEC 5.8.5); a
// nil or empty member's layer did not pass. CPUFormat is the envelope's; Code,
// Config, PlatformArtifact and CodeMeasurement the provenance layer's;
// EnclaveMeasurement the quote layer's; ExpectedMeasurement the policy
// assembly's. The fingerprints are unverified: TLSKeyFingerprint as the
// document sent it, HPKEKeyFingerprint the SHA-256 of the HPKE key.
type Partial struct {
	CPUFormat           string
	Code                *Code
	Config              *Config
	PlatformArtifact    *Code
	CodeMeasurement     [][]byte
	EnclaveMeasurement  [][]byte
	ExpectedMeasurement [][]byte
	TLSKeyFingerprint   []byte
	HPKEKeyFingerprint  []byte
}

// Error is a failed verification; Code is a code of verifier/SPEC.md section 6,
// Cause the nested Sigstore code under PROVENANCE_BUNDLE (6.1.3, "" none), Partial
// the facts of the layers that passed (set by VerifyAttestation, nil from Stage) and Error() is "<CODE>: <detail>".
type Error struct {
	Code    string
	Detail  string
	Cause   string
	Partial *Partial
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

func artifact(a Verifier.Artifact) Code {
	return Code{text(a.Dtor_repo()), text(a.Dtor_tag()), text(a.Dtor_commit()), text(a.Dtor_subjectName()), _dafny.ToByteArray(a.Dtor_digest())}
}

func config(c Verifier.ConfigId) *Config {
	return &Config{text(c.Dtor_name()), _dafny.ToByteArray(c.Dtor_digest()), text(c.Dtor_endorsementRef()), text(c.Dtor_signingKeyHint()), text(c.Dtor_registryId()), c.Dtor_approvalTime().Int64()}
}

// partial is the core's Partial; an absent fact is nil (a register list nil, not empty).
func partial(p Verifier.Partial) *Partial {
	out := &Partial{}
	if p.Dtor_cpuFormat().Is_Some() {
		out.CPUFormat = text(p.Dtor_cpuFormat().Dtor_value().(_dafny.Sequence))
	}
	if p.Dtor_code().Is_Some() {
		a := artifact(p.Dtor_code().Dtor_value().(Verifier.Artifact))
		out.Code = &a
	}
	if p.Dtor_config().Is_Some() {
		out.Config = config(p.Dtor_config().Dtor_value().(Verifier.ConfigId))
	}
	if p.Dtor_platformArtifact().Is_Some() {
		a := artifact(p.Dtor_platformArtifact().Dtor_value().(Verifier.Artifact))
		out.PlatformArtifact = &a
	}
	regs := func(o Std_Wrappers.Option) [][]byte {
		if !o.Is_Some() {
			return nil
		}
		return bytesOf(o.Dtor_value().(_dafny.Sequence))
	}
	out.CodeMeasurement, out.EnclaveMeasurement, out.ExpectedMeasurement = regs(p.Dtor_codeMeasurement()), regs(p.Dtor_enclaveMeasurement()), regs(p.Dtor_expectedMeasurement())
	if p.Dtor_tlsKey().Is_Some() {
		out.TLSKeyFingerprint = _dafny.ToByteArray(p.Dtor_tlsKey().Dtor_value().(_dafny.Sequence))
	}
	if p.Dtor_hpkeKeyFp().Is_Some() {
		out.HPKEKeyFingerprint = _dafny.ToByteArray(p.Dtor_hpkeKeyFp().Dtor_value().(_dafny.Sequence))
	}
	return out
}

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
	r := &Result{
		Platform:           text(o.Dtor_platform()),
		CodeDigest:         _dafny.ToByteArray(o.Dtor_code().Dtor_digest()),
		Code:               artifact(o.Dtor_code()),
		PlatformArtifact:   artifact(o.Dtor_platformArtifact()),
		Containers:         bytesOf(o.Dtor_containers()),
		CodeMeasurement:    bytesOf(o.Dtor_codeMeasurement()),
		EnclaveMeasurement: bytesOf(o.Dtor_enclaveMeasurement()),
		TLSKeyFingerprint:  _dafny.ToByteArray(o.Dtor_tlsKey()),
		HPKEKey:            _dafny.ToByteArray(o.Dtor_hpkeKey()),
		Expiry:             o.Dtor_expiry().Int64(),
	}
	if o.Dtor_config().Is_Some() {
		r.Config = config(o.Dtor_config().Dtor_value().(Verifier.ConfigId))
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
// The error is an *Error with the Partial facts of the layers that passed.
func VerifyAttestation(document, nonce, trust, policy []byte, now int64) (*Result, error) {
	res := Verifier.Companion_Default___.VerifyJson(crypto, _dafny.SeqOfBytes(document), _dafny.SeqOfBytes(nonce), _dafny.SeqOfBytes(trust), _dafny.SeqOfBytes(policy), _dafny.IntOfInt64(now))
	if res.Is_Failure() {
		rj := res.Dtor_error().(Verifier.Rejection)
		e := fault(rj.Dtor_fault()).(*Error)
		e.Partial = partial(rj.Dtor_partial())
		return nil, e
	}
	return result(res.Dtor_value().(Verifier.Outcome)), nil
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
