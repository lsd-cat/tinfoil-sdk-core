// Package verifier is the Tinfoil attestation verifier (verifier/SPEC.md)
// through the Dafny core (docs/verifier.md): the typed trust and policy to the
// core's Trust and Policy, Verify over the cryptography trait object, the
// Outcome back to native values. Every decision about the document, the quote
// and the policy is the core's; this package converts and returns errors.
package verifier

import (
	"encoding/hex"
	"strings"

	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Sigstore"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Std_Wrappers"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/Verifier"
	_dafny "github.com/lsd-cat/tinfoil-sdk-core/ports/go/generated/dafny"
	"github.com/lsd-cat/tinfoil-sdk-core/ports/go/internal/native"
)

var crypto = native.VerifierCrypto{}

// TinfoilKeys is the Tinfoil key sets of SPEC 3.6.6 as SPKI DER (registry roots empty when the config keys are replaced).
type TinfoilKeys struct {
	ConfigKeys    [][]byte
	FreshnessKeys [][]byte
	RegistryRoots [][]byte
}

// Trust is the trust material of verifier/SPEC.md section 4: the Sigstore
// trusted root (exact JSON bytes), the AMD KDS cert_chain PEM per product line
// (ASK then ARK), the Intel SGX root PEM and the Tinfoil keys (nil: the signing key of 4.4.1 for each).
type Trust struct {
	SigstoreRoot []byte
	AmdChains    [][]byte
	IntelRootPem []byte
	TinfoilKeys  *TinfoilKeys
}

// Pin is the pin of SPEC 3.6: "owner/name" or, with Project, "org/project"; an optional tag ("" none) and SHA-256 digest (nil none).
type Pin struct {
	Repo    string
	Tag     string
	Digest  []byte
	Project bool
}

// Policy is the policy of SPEC 3.6: the pin, the freshness maximum age in seconds (0: 7 days),
// the pinned SEV-SNP launch register (nil none) and the registry ids (3.6.5; empty: the public registry).
type Policy struct {
	Pin          Pin
	MaxAge       int64
	PinnedLaunch []byte
	RegistryIds  []string
}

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

func str(s string) _dafny.Sequence { return _dafny.UnicodeSeqOfUtf8Bytes(s) }

func opt(ok bool, v interface{}) Std_Wrappers.Option {
	if !ok {
		return Std_Wrappers.Companion_Option_.Create_None_()
	}
	return Std_Wrappers.Companion_Option_.Create_Some_(v)
}

func seqOfBytes(bs [][]byte) _dafny.Sequence {
	vals := make([]interface{}, len(bs))
	for i, b := range bs {
		vals[i] = _dafny.SeqOfBytes(b)
	}
	return _dafny.SeqOf(vals...)
}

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

// chk is the value of a Chk, or its fault.
func chk(c Verifier.Chk) (interface{}, error) {
	if c.Is_Err() {
		return nil, fault(c.Dtor_fault())
	}
	return c.Dtor_value(), nil
}

func keys(k [][]byte, replaced bool) _dafny.Sequence {
	if !replaced {
		return Verifier.Companion_Default___.DefaultKeys()
	}
	return seqOfBytes(k)
}

func trust(t Trust) Verifier.Trust {
	tk := t.TinfoilKeys
	if tk == nil {
		tk = &TinfoilKeys{}
	}
	return Verifier.Companion_Trust_.Create_Trust_(_dafny.SeqOfBytes(t.SigstoreRoot), seqOfBytes(t.AmdChains), _dafny.SeqOfBytes(t.IntelRootPem),
		keys(tk.ConfigKeys, t.TinfoilKeys != nil), keys(tk.FreshnessKeys, t.TinfoilKeys != nil), keys(tk.RegistryRoots, t.TinfoilKeys != nil))
}

func verify(document, nonce []byte, t Trust, pin Verifier.Pin, policy Policy, now int64) (*Result, error) {
	ids := make([]interface{}, len(policy.RegistryIds))
	for i, id := range policy.RegistryIds {
		ids[i] = str(id)
	}
	p := Verifier.Companion_Policy_.Create_Policy_(pin, _dafny.IntOfInt64(policy.MaxAge), opt(policy.PinnedLaunch != nil, _dafny.SeqOfBytes(policy.PinnedLaunch)), _dafny.SeqOf(ids...))
	res := Verifier.Companion_Default___.Verify(crypto, _dafny.SeqOfBytes(document), _dafny.SeqOfBytes(nonce), trust(t), p, _dafny.IntOfInt64(now))
	if res.Is_Failure() {
		return nil, fault(res.Dtor_error().(Verifier.VerFault))
	}
	o := res.Dtor_value().(Verifier.Outcome)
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
	return r, nil
}

// VerifyAttestation verifies a Tinfoil v3 attestation document (exact JSON
// bytes) fetched under the caller's 32-byte nonce, against trust and policy, at
// now seconds since the epoch (SPEC 3.7). The error is an *Error.
func VerifyAttestation(document, nonce []byte, trust Trust, policy Policy, now int64) (*Result, error) {
	pin := policy.Pin
	return verify(document, nonce, trust, Verifier.Companion_Pin_.Create_Pin_(str(pin.Repo), opt(pin.Tag != "", str(pin.Tag)), opt(pin.Digest != nil, _dafny.SeqOfBytes(pin.Digest)), pin.Project), policy, now)
}

func regs(rs [][]byte) string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = hex.EncodeToString(r)
	}
	return strings.Join(out, ",")
}

// Stage runs one tinfoil-conformance stage over the core, as RunStage of
// verifier/fixtures.dfy: the verified facts as "name=value;..." (registers
// comma-separated, an unfixed one empty), or an *Error whose message is the
// outcome text. For the harness; nonce nil is none.
func Stage(stage string, document, nonce []byte, repo string, t Trust, now int64, project bool, registryIds []string) (string, error) {
	V, c, tr := Verifier.Companion_Default___, crypto, trust(t)
	if stage == "verify-attestation-v3" {
		if len(nonce) != 32 {
			return "", &Error{Code: "INVALID_INPUT", Detail: "nonce: not 32 bytes"}
		}
		pin, err := chk(V.ParsePinOf(str(repo), project)) // the pin text of the fixture, as RunStage parses it
		if err != nil {
			return "", err
		}
		o, err := verify(document, nonce, t, pin.(Verifier.Pin), Policy{RegistryIds: registryIds}, now)
		if err != nil {
			return "", err
		}
		config := ""
		if o.Config != nil {
			config = ";config_digest=" + hex.EncodeToString(o.Config.Digest) + ";config_name=" + o.Config.Name + ";registry_id=" + o.Config.RegistryId + ";runtime_tag=" + o.Code.Tag + ";container_digests=" + regs(o.Containers)
		}
		return "code_digest=" + hex.EncodeToString(o.CodeDigest) + ";code_measurement=" + regs(o.CodeMeasurement) + ";enclave_measurement=" + regs(o.EnclaveMeasurement) +
			";tls_public_key_fp=" + hex.EncodeToString(o.TLSKeyFingerprint) + ";hpke_public_key=" + hex.EncodeToString(o.HPKEKey) + config, nil
	}
	if nonce != nil && len(nonce) != 32 {
		return "", &Error{Code: "INVALID_INPUT", Detail: "nonce: not 32 bytes"}
	}
	env, err := chk(V.CheckEnvelope(c, _dafny.SeqOfBytes(document), opt(nonce != nil, _dafny.SeqOfBytes(nonce))))
	if err != nil {
		return "", err
	}
	doc := env.(Verifier.Env).Dtor_doc()
	format := text(doc.Dtor_cpuFormat())
	switch stage {
	case "v3-check-envelope":
		return "cpu_evidence_format=" + format, nil
	case "v3-authenticate-provenance":
		pin, err := chk(V.ParsePin(str(repo)))
		if err != nil {
			return "", err
		}
		out, err := chk(V.AuthenticateCode(c, doc, pin.(Verifier.Pin), tr.Dtor_sigstoreRoot()))
		if err != nil {
			return "", err
		}
		v := out.(Verifier.CodeOut).Dtor_values()
		return "code_digest=" + hex.EncodeToString(_dafny.ToByteArray(out.(Verifier.CodeOut).Dtor_artifact().Dtor_digest())) +
			";code_measurement=" + regs([][]byte{_dafny.ToByteArray(v.Dtor_launch()), _dafny.ToByteArray(v.Dtor_rtmr1()), _dafny.ToByteArray(v.Dtor_rtmr2())}), nil
	case "v3-assemble-policy":
		_, err := chk(V.AuthenticatePlatform(c, doc, tr.Dtor_sigstoreRoot()))
		return "", err
	case "v3-authenticate-quote":
		if format == text(V.SevFormat()) {
			q, err := chk(V.AuthenticateSev(c, doc, tr, _dafny.IntOfInt64(now)))
			if err != nil {
				return "", err
			}
			return "enclave_measurement=" + hex.EncodeToString(_dafny.ToByteArray(q.(Verifier.Quote).Dtor_report().Dtor_measurement())), nil
		}
		if format != text(V.TdxFormat()) {
			return "", &Error{Code: "INTERNAL", Detail: "cpu_evidence.format: not a known platform"}
		}
		q, err := chk(V.AuthenticateTdx(c, doc, tr, _dafny.IntOfInt64(now)))
		if err != nil {
			return "", err
		}
		return "enclave_measurement=" + regs(bytesOf(V.Registers(q.(Verifier.TdxAuth).Dtor_quote()))), nil
	}
	return "", &Error{Code: "INVALID_INPUT", Detail: "unknown stage " + stage}
}
