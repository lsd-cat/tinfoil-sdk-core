// Package sigstore is the Sigstore bundle verifier (sigstore/SPEC.md) through
// the Dafny core (docs/sigstore.md): the policy as JSON (SPEC 3.8) to the
// core's VerifyJson over the native object, the Verified back to native
// values. Every decision about the bundle, the root and the policy is the
// core's; this package converts and returns errors.
package sigstore

import (
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Sigstore"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Std_Wrappers"
	_dafny "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/dafny"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/internal/native"
)

var crypto = native.Native{}

// Artifact is the artifact (3.4): its bytes, or its SHA-256 digest.
type Artifact struct {
	Data   []byte
	Digest []byte
}

// Extension is one Fulcio extension of a verified identity: its OID and value.
type Extension struct {
	OID   string
	Value string
}

// Signer is the verified signer: a certificate identity (San) or a trusted key (Hint).
type Signer struct {
	Hint       string
	SanType    string
	San        string
	Issuer     string
	Extensions []Extension
}

// Result is what a verified bundle proves (the core's Verified): the signer,
// the observer times (seconds), the counted logs and the in-toto statement.
type Result struct {
	Signer        Signer
	ObserverTimes []int64
	Logs          int64
	Ctlogs        int64
	Statement     []byte
}

// Error is a failed verification; Code is a code of sigstore/SPEC.md section 6 and Error() is "<CODE>: <detail>".
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

// TrustedRoot is a trusted root the core has parsed and checked (section 4) once, for many Verify calls.
type TrustedRoot struct{ root Sigstore.Root }

func opt(ok bool, v interface{}) Std_Wrappers.Option {
	if !ok {
		return Std_Wrappers.Companion_Option_.Create_None_()
	}
	return Std_Wrappers.Companion_Option_.Create_Some_(v)
}

func fault(f Sigstore.SigFault) error {
	return &Error{Code: Sigstore.Companion_Default___.CodeString(f.Dtor_code()).VerbatimString(false), Detail: f.Dtor_message().VerbatimString(false)}
}

func result(v Sigstore.Verified) *Result {
	s := v.Dtor_signer()
	r := &Result{Logs: v.Dtor_logs().Int64(), Ctlogs: v.Dtor_ctlogs().Int64()}
	if s.Is_KeyOut() {
		r.Signer.Hint = s.Dtor_hint().VerbatimString(false)
	} else {
		san := s.Dtor_san()
		r.Signer.SanType = "OTHER_NAME"
		if san.Dtor_sanType().Is_URI() {
			r.Signer.SanType = "URI"
		} else if san.Dtor_sanType().Is_EMAIL() {
			r.Signer.SanType = "EMAIL"
		}
		r.Signer.San = san.Dtor_value().VerbatimString(false)
		if s.Dtor_issuer().Is_Some() {
			r.Signer.Issuer = s.Dtor_issuer().Dtor_value().(_dafny.Sequence).VerbatimString(false)
		}
		fulcio := s.Dtor_fulcio()
		for i := uint32(0); i < fulcio.Cardinality(); i++ {
			t := fulcio.Select(i).(_dafny.Tuple)
			r.Signer.Extensions = append(r.Signer.Extensions, Extension{(*t.IndexInt(0)).(_dafny.Sequence).VerbatimString(false), (*t.IndexInt(1)).(_dafny.Sequence).VerbatimString(false)})
		}
	}
	times := v.Dtor_observerTimes()
	for i := uint32(0); i < times.Cardinality(); i++ {
		r.ObserverTimes = append(r.ObserverTimes, times.Select(i).(Sigstore.Instant).Dtor_sec().Int64())
	}
	if v.Dtor_statement().Is_Some() {
		r.Statement = _dafny.ToByteArray(v.Dtor_statement().Dtor_value().(_dafny.Sequence))
	}
	return r
}

func artifactInput(a Artifact) Sigstore.ArtifactInput {
	return Sigstore.Companion_ArtifactInput_.Create_ArtifactInput_(opt(a.Data != nil, _dafny.SeqOfBytes(a.Data)), opt(a.Digest != nil, _dafny.SeqOfBytes(a.Digest)))
}

func outcome(res Std_Wrappers.Result) (*Result, error) {
	if res.Is_Failure() {
		return nil, fault(res.Dtor_error().(Sigstore.SigFault))
	}
	return result(res.Dtor_value().(Sigstore.Verified)), nil
}

// LoadTrustedRoot parses and checks a trusted root (exact JSON bytes) once; the error is an *Error (INVALID_TRUSTED_ROOT).
func LoadTrustedRoot(root []byte) (*TrustedRoot, error) {
	c := Sigstore.Companion_Default___.LoadRoot(crypto, _dafny.SeqOfBytes(root))
	if c.Is_Err() {
		return nil, fault(c.Dtor_fault())
	}
	return &TrustedRoot{c.Dtor_value().(Sigstore.Root)}, nil
}

// VerifyBundle verifies a Sigstore bundle (exact JSON bytes) against a trusted
// root (exact JSON bytes) under policy (the JSON object of SPEC 3.8) for
// artifact. The error is an *Error.
func VerifyBundle(bundle, root, policy []byte, artifact Artifact) (*Result, error) {
	return outcome(Sigstore.Companion_Default___.VerifyJson(crypto, _dafny.SeqOfBytes(bundle), _dafny.SeqOfBytes(root), _dafny.SeqOfBytes(policy), artifactInput(artifact)))
}

// VerifyWithRoot is VerifyBundle over a root loaded once by LoadTrustedRoot (the core's VerifyJsonWithRoot).
func VerifyWithRoot(bundle []byte, root *TrustedRoot, policy []byte, artifact Artifact) (*Result, error) {
	return outcome(Sigstore.Companion_Default___.VerifyJsonWithRoot(crypto, _dafny.SeqOfBytes(bundle), root.root, _dafny.SeqOfBytes(policy), artifactInput(artifact)))
}
