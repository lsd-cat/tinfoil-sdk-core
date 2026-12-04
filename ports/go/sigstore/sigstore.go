// Package sigstore is the Sigstore bundle verifier (sigstore/SPEC.md) through
// the Dafny core (docs/sigstore.md): the policy mapping to the core's Policy,
// Verify over the cryptography trait object, the result back to native values.
// Every decision about the bundle, the root and the policy is the core's; this
// package converts and returns errors.
//
// The policy is the mapping of sigstore/SPEC.md 3.5 in the shape of the
// conformance fixtures (conformance/schema/sigstore-fixture.schema.json), so
// the fixture's policy object unmarshals into it.
package sigstore

import (
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Kit_Hex"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Sigstore"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Std_Wrappers"
	_dafny "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/dafny"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/internal/native"
)

var crypto = native.SigstoreCrypto{}

// Policy is the policy of SPEC 3.5: Identity (a certificate identity) or Keys
// (a trusted key set), the log thresholds, the observer time rule, the subject
// selector ("any", "first" or a name) and the optional clock (seconds since the
// epoch, 3.6.2; nil when the policy relies on observer times alone).
type Policy struct {
	Identity            *Identity    `json:"identity,omitempty"`
	Keys                []TrustedKey `json:"keys,omitempty"`
	TlogThreshold       int64        `json:"tlog_threshold"`
	SctThreshold        int64        `json:"sct_threshold"`
	RequireObserverTime bool         `json:"require_observer_time"`
	SubjectSelector     string       `json:"subject_selector"`
	Now                 *int64       `json:"now,omitempty"`
}

// Identity is a certificate identity: exactly one of San and SanPattern, the SAN type ("URI", "EMAIL", "OTHER_NAME"), the issuer and the Fulcio extensions.
type Identity struct {
	San        *string     `json:"san,omitempty"`
	SanPattern *string     `json:"san_pattern,omitempty"`
	SanType    string      `json:"san_type"`
	Issuer     string      `json:"issuer"`
	Extensions []Extension `json:"extensions"`
}

// Extension is one Fulcio extension the identity requires: its OID and value.
type Extension struct {
	OID   string `json:"oid"`
	Value string `json:"value"`
}

// TrustedKey is a key of a key set: SpkiHex with Algorithm, or CertificateDerHex (3.5.9); an optional Hint and validity Window.
type TrustedKey struct {
	SpkiHex           *string `json:"spki_hex,omitempty"`
	Algorithm         *string `json:"algorithm,omitempty"`
	CertificateDerHex *string `json:"certificate_der_hex,omitempty"`
	Hint              *string `json:"hint,omitempty"`
	ValidFor          *Window `json:"valid_for,omitempty"`
}

// Window is a validity window of RFC 3339 timestamps; End nil is open.
type Window struct {
	Start string  `json:"start"`
	End   *string `json:"end,omitempty"`
}

// Artifact is the artifact (3.4): its bytes, or its SHA-256 digest.
type Artifact struct {
	Data   []byte
	Digest []byte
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

func invalid(detail string) error { return &Error{Code: "INVALID_POLICY", Detail: detail} }

func str(s string) _dafny.Sequence { return _dafny.UnicodeSeqOfUtf8Bytes(s) }

func opt(ok bool, v interface{}) Std_Wrappers.Option {
	if !ok {
		return Std_Wrappers.Companion_Option_.Create_None_()
	}
	return Std_Wrappers.Companion_Option_.Create_Some_(v)
}

func optStr(s *string) Std_Wrappers.Option {
	if s == nil {
		return opt(false, nil)
	}
	return opt(true, str(*s))
}

func hexOf(h, what string) (_dafny.Sequence, error) {
	o := Kit_Hex.Companion_Default___.DecodeHex(str(h))
	if !o.Is_Some() {
		return nil, invalid(what + ": not hex")
	}
	return o.Dtor_value().(_dafny.Sequence), nil
}

func nat(n int64, what string) (_dafny.Int, error) {
	if n < 0 {
		return _dafny.Zero, invalid(what + ": not a natural number")
	}
	return _dafny.IntOfInt64(n), nil
}

func instant(s, what string) (Sigstore.Instant, error) {
	o := Sigstore.Companion_Default___.ParseTimestamp(str(s))
	if !o.Is_Some() {
		return Sigstore.Instant{}, invalid(what + ": not an RFC 3339 timestamp")
	}
	return o.Dtor_value().(Sigstore.Instant), nil
}

func sanType(name string) (Sigstore.SanType, error) {
	switch name {
	case "URI":
		return Sigstore.Companion_SanType_.Create_URI_(), nil
	case "EMAIL":
		return Sigstore.Companion_SanType_.Create_EMAIL_(), nil
	case "OTHER_NAME":
		return Sigstore.Companion_SanType_.Create_OTHER__NAME_(), nil
	}
	return Sigstore.SanType{}, invalid("san_type: unknown")
}

func key(k TrustedKey) (Sigstore.TrustedKey, error) {
	window := opt(false, nil)
	if k.ValidFor != nil {
		start, err := instant(k.ValidFor.Start, "valid_for.start")
		if err != nil {
			return Sigstore.TrustedKey{}, err
		}
		end := opt(false, nil)
		if k.ValidFor.End != nil {
			e, err := instant(*k.ValidFor.End, "valid_for.end")
			if err != nil {
				return Sigstore.TrustedKey{}, err
			}
			end = opt(true, e)
		}
		window = opt(true, Sigstore.Companion_Window_.Create_Window_(start, end))
	}
	if k.CertificateDerHex != nil {
		if k.SpkiHex != nil {
			return Sigstore.TrustedKey{}, invalid("keys: both spki_hex and certificate_der_hex")
		}
		der, err := hexOf(*k.CertificateDerHex, "certificate_der_hex")
		if err != nil {
			return Sigstore.TrustedKey{}, err
		}
		return Sigstore.Companion_TrustedKey_.Create_PinnedCert_(der, optStr(k.Hint), window), nil
	}
	if k.SpkiHex == nil || k.Algorithm == nil {
		return Sigstore.TrustedKey{}, invalid("keys: spki_hex and algorithm required")
	}
	spki, err := hexOf(*k.SpkiHex, "spki_hex")
	if err != nil {
		return Sigstore.TrustedKey{}, err
	}
	return Sigstore.Companion_TrustedKey_.Create_TrustedKey_(spki, str(*k.Algorithm), optStr(k.Hint), window), nil
}

func policyOf(p Policy) (Sigstore.Policy, error) {
	var kind Sigstore.PolicyKind
	if p.Identity != nil {
		id := p.Identity
		if (id.San == nil) == (id.SanPattern == nil) {
			return Sigstore.Policy{}, invalid("exactly one of san and san_pattern")
		}
		san := Sigstore.Companion_SanSpec_.Create_Exact_(str(""))
		if id.San != nil {
			san = Sigstore.Companion_SanSpec_.Create_Exact_(str(*id.San))
		} else {
			san = Sigstore.Companion_SanSpec_.Create_Pat_(str(*id.SanPattern))
		}
		exts := make([]interface{}, len(id.Extensions))
		for i, e := range id.Extensions {
			exts[i] = _dafny.TupleOf(str(e.OID), str(e.Value))
		}
		st, err := sanType(id.SanType)
		if err != nil {
			return Sigstore.Policy{}, err
		}
		kind = Sigstore.Companion_PolicyKind_.Create_CertIdentity_(Sigstore.Companion_Identity_.Create_Identity_(san, st, str(id.Issuer), _dafny.SeqOf(exts...)))
	} else {
		keys := make([]interface{}, len(p.Keys))
		for i, k := range p.Keys {
			var err error
			if keys[i], err = key(k); err != nil {
				return Sigstore.Policy{}, err
			}
		}
		kind = Sigstore.Companion_PolicyKind_.Create_KeySet_(_dafny.SeqOf(keys...))
	}
	var selector Sigstore.Selector
	switch p.SubjectSelector {
	case "any":
		selector = Sigstore.Companion_Selector_.Create_Any_()
	case "first":
		selector = Sigstore.Companion_Selector_.Create_First_()
	default:
		selector = Sigstore.Companion_Selector_.Create_Named_(str(p.SubjectSelector))
	}
	now := opt(false, nil)
	if p.Now != nil {
		n, err := nat(*p.Now, "now")
		if err != nil {
			return Sigstore.Policy{}, err
		}
		now = opt(true, Sigstore.Companion_Instant_.Create_Instant_(n, _dafny.Zero))
	}
	tlog, err := nat(p.TlogThreshold, "tlog_threshold")
	if err != nil {
		return Sigstore.Policy{}, err
	}
	sct, err := nat(p.SctThreshold, "sct_threshold")
	if err != nil {
		return Sigstore.Policy{}, err
	}
	return Sigstore.Companion_Policy_.Create_Policy_(kind, tlog, sct, selector, p.RequireObserverTime, now), nil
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

// LoadTrustedRoot parses and checks a trusted root (exact JSON bytes) once; the error is an *Error (INVALID_TRUSTED_ROOT).
func LoadTrustedRoot(root []byte) (*TrustedRoot, error) {
	c := Sigstore.Companion_Default___.LoadRoot(crypto, _dafny.SeqOfBytes(root))
	if c.Is_Err() {
		return nil, fault(c.Dtor_fault())
	}
	return &TrustedRoot{c.Dtor_value().(Sigstore.Root)}, nil
}

// VerifyBundle verifies a Sigstore bundle (exact JSON bytes) against a trusted
// root (exact JSON bytes) under policy for artifact. The error is an *Error.
func VerifyBundle(bundle, root []byte, policy Policy, artifact Artifact) (*Result, error) {
	p, err := policyOf(policy)
	if err != nil {
		return nil, err
	}
	res := Sigstore.Companion_Default___.Verify(crypto, _dafny.SeqOfBytes(bundle), _dafny.SeqOfBytes(root), p, artifactInput(artifact))
	if res.Is_Failure() {
		return nil, fault(res.Dtor_error().(Sigstore.SigFault))
	}
	return result(res.Dtor_value().(Sigstore.Verified)), nil
}

// VerifyWithRoot is VerifyBundle over a root loaded once by LoadTrustedRoot (the core's VerifyWithRoot).
func VerifyWithRoot(bundle []byte, root *TrustedRoot, policy Policy, artifact Artifact) (*Result, error) {
	p, err := policyOf(policy)
	if err != nil {
		return nil, err
	}
	res := Sigstore.Companion_Default___.VerifyWithRoot(crypto, _dafny.SeqOfBytes(bundle), root.root, p, artifactInput(artifact))
	if res.Is_Err() {
		return nil, fault(res.Dtor_fault())
	}
	return result(res.Dtor_value().(Sigstore.Verified)), nil
}
