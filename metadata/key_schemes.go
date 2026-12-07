// Copyright 2026 The Update Framework Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License
//
// SPDX-License-Identifier: Apache-2.0
//

package metadata

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/sigstore/sigstore/pkg/signature"
)

var (
	// ErrAlreadyRegistered is returned by registration functions if there a
	// key scheme has already been registered. This may happen if go-tuf is
	// updated and support for a new scheme is added, so users can choose to
	// ignore this error if they are sure go-tuf will have the same semantics.
	ErrAlreadyRegistered = errors.New("key scheme is already registered")

	errMismatchedScheme = errors.New("key type and scheme not compatible with verifier")
	errUnknownScheme    = errors.New("unknown key scheme")
)

// KeySchemeID is a combination of the TUF "KEYTYPE" and "SCHEME" values from
// a [Key] definition. This uniquely identifies the algorithm needed to verify
// a key scheme with a given key type.
//
// TODO: Type and Scheme should probably be different types.
// TODO: Should this actually just be the key scheme? Is it possible for
// different key types to use the same scheme?
type KeySchemeID struct {
	Type   string `json:"keytype"`
	Scheme string `json:"scheme"`
}

// String pretty-prints a [KeySchemeID].
func (ksid KeySchemeID) String() string {
	return fmt.Sprintf("%s key with scheme %s", ksid.Type, ksid.Scheme)
}

// toKeySchemeID returns the [KeySchemeID] of the [Key].
func (k *Key) toKeySchemeID() KeySchemeID {
	return KeySchemeID{
		Type:   k.Type,
		Scheme: k.Scheme,
	}
}

// signerOpts returns the [crypto.SignerOpts] associated with this signing
// scheme.
func (ksid KeySchemeID) signerOpts() (crypto.SignerOpts, error) {
	switch {
	case ksid == ksidEd25519 || ksid.Type == KeyTypeMLDSA:
		return crypto.Hash(0), nil
	case ksid == ksidRSASSA_PSS_SHA256:
		return &rsa.PSSOptions{Hash: crypto.SHA256}, nil
	case ksid == ksidECDSA_SHA2_P256 || ksid == ksidECDSA_SHA2_P256_COMPAT:
		return crypto.SHA256, nil
	case ksid == ksidECDSA_SHA2_P384:
		return crypto.SHA384, nil
	}
	return nil, fmt.Errorf("cannot compute hash function for unknown %s", ksid)
}

var (
	ksidEd25519           = KeySchemeID{Type: KeyTypeEd25519, Scheme: KeySchemeEd25519}
	ksidECDSA_SHA2_P256   = KeySchemeID{Type: KeyTypeECDSA, Scheme: KeySchemeECDSA_SHA2_P256}
	ksidECDSA_SHA2_P384   = KeySchemeID{Type: KeyTypeECDSA, Scheme: KeySchemeECDSA_SHA2_P384}
	ksidRSASSA_PSS_SHA256 = KeySchemeID{Type: KeyTypeRSA, Scheme: KeySchemeRSASSA_PSS_SHA256}
	ksidMLDSA44v1         = KeySchemeID{Type: KeyTypeMLDSA, Scheme: KeySchemeMLDSA44}
	ksidMLDSA65v1         = KeySchemeID{Type: KeyTypeMLDSA, Scheme: KeySchemeMLDSA65}
	ksidMLDSA87v1         = KeySchemeID{Type: KeyTypeMLDSA, Scheme: KeySchemeMLDSA87}

	// Backward-compatibility for ancient TUF versions where the key type was
	// also the scheme.
	ksidECDSA_SHA2_P256_COMPAT = KeySchemeID{Type: KeyTypeECDSA_SHA2_P256_COMPAT, Scheme: KeySchemeECDSA_SHA2_P256}
)

// VerifierFunc is the function called to verify whether a signature is valid
type VerifierFunc func(key *Key, payload io.Reader, sig []byte) (bool, error)

type KeySchemeAlgorithm struct {
	// Prepare is called by both [Metadata.Sign] and [Metadata.VerifyDelegate]
	// to convert a paylaod to be signed into an alternative form that will
	// actually be signed. This is primarily needed because of the custom
	// pre-hashing scheme defined by TAP 21 for ML-DSA, but may be used by
	// custom signature schemes.
	//
	// Note that this is distinct from the pre-hashing scheme that most
	// signature algorithms use (with the exception of the default EdDSA mode)
	// where [crypto.SignerOpts] returns a hash algorithm that is used to hash
	// the payload before performing the cryptographic signing operation. In
	// order to configure that hash, specify a [SignerOpts].
	//
	// You must take great care when registering a [KeySchemeAlgorithm] with a
	// Prepare function, as they may cause you to incorrectly sign or verify
	// messages silently. If in any doubt, you should not use this.
	//
	// This field is optional. If it is set to nil, the payload is passed
	// verbatim to the signing and verification functions.
	Prepare func(key *Key, payload io.Reader) (io.ReadCloser, error)

	// Verifier is by [Metadata.VerifyDelegate] in order to verify the
	// signature of a TUF metadata payload for the given [KeySchemeID].
	Verifier VerifierFunc

	// TODO: Should we provide a mechanism to provide a mapping of
	// [crypto.PublicKey] implementations to KeySchemeID? KeyFromPublicKey
	// needs to open-code all of the mappings of public key implementations to
	// (effectively) KeySchemeID but this really should be extensible if the
	// verifiers are extensible.

	// not constructable directly
	dummyField [0]byte
}

func (algo KeySchemeAlgorithm) validate() error {
	if algo.Verifier == nil {
		return fmt.Errorf("no verifier provided")
	}
	return nil
}

// AlgorithmOption is used by [RegisterKeyScheme] to
type AlgorithmOption func(*KeySchemeAlgorithm) error

// WithVerifier configures [KeySchemeAlgorithm] with the given [VerifierFunc].
// This is a required field for an algorithm registration to be valid.
//
// TODO: Maybe we should default to using the sigstore verifier? But then we
// will need to always receive [crypto.Hash] (or more ideally,
// [crypto.SignerOpts] and convert it)...
func WithVerifier(fn VerifierFunc) AlgorithmOption {
	return func(algo *KeySchemeAlgorithm) error {
		algo.Verifier = fn
		return nil
	}
}

// WithPrepareFunc configures [KeySchemeAlgorithm] with the given payload
// preparation function. If in any doubt, you should not use this.
func WithPrepare(fn func(key *Key, payload io.Reader) (io.ReadCloser, error)) AlgorithmOption {
	return func(algo *KeySchemeAlgorithm) error {
		algo.Prepare = fn
		return nil
	}
}

var (
	schemes     = make(map[KeySchemeID]*KeySchemeAlgorithm, 32)
	schemesLock sync.RWMutex
)

func RegisterKeyScheme(ksid KeySchemeID, opts ...AlgorithmOption) error {
	var (
		algo KeySchemeAlgorithm
		errs = make([]error, 0, len(opts))
	)
	for _, opt := range opts {
		errs = append(errs, opt(&algo))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	// Make sure the algorithm definition is valid.
	if err := algo.validate(); err != nil {
		return fmt.Errorf("invalid algorithm definition for %s: %w", ksid, err)
	}

	schemesLock.Lock()
	defer schemesLock.Unlock()

	if _, known := schemes[ksid]; known {
		return fmt.Errorf("register %s: %w", ksid, ErrAlreadyRegistered)
	}
	schemes[ksid] = &algo
	return nil
}

func mustRegisterKeyScheme(ksid KeySchemeID, opts ...AlgorithmOption) {
	if err := RegisterKeyScheme(ksid, opts...); err != nil {
		panic(err)
	}
}

func getKeySchemeAlgorithm(ksid KeySchemeID) (*KeySchemeAlgorithm, bool) {
	schemesLock.RLock()
	algo, ok := schemes[ksid]
	schemesLock.RUnlock()
	return algo, ok
}

func prepareSignaturePayload(key *Key, payload io.Reader) (io.ReadCloser, error) {
	ksid := key.toKeySchemeID()
	algo, registered := getKeySchemeAlgorithm(ksid)
	if !registered || algo.Prepare == nil {
		// Payload should be used as-is (if unregistered ).
		return io.NopCloser(payload), nil
	}
	return algo.Prepare(key, payload)
}

func getSignatureVerifier(ksid KeySchemeID) (VerifierFunc, bool) {
	algo, ok := getKeySchemeAlgorithm(ksid)
	if !ok {
		return nil, false
	}
	return algo.Verifier, true
}

func checkKeySchemeID(key *Key, allowed ...KeySchemeID) error {
	needle := key.toKeySchemeID()
	if !slices.Contains(allowed, needle) {
		return fmt.Errorf("%w: %s with %s scheme", errMismatchedScheme, needle.Type, needle.Scheme)
	}
	return nil
}

// keyToCrypto converts a [Key] to the [crypto.PublicKey] and
// [crypto.SignerOpts] needed to validate the key.
func keyToCrypto(key *Key) (crypto.PublicKey, crypto.SignerOpts, error) {
	publicKey, err := key.ToPublicKey()
	if err != nil {
		return nil, nil, err
	}
	signerOpts, err := key.toKeySchemeID().signerOpts()
	if err != nil {
		return nil, nil, err
	}
	return publicKey, signerOpts, nil
}

// rsaPSSVerify implements the "rsassa-pss-sha256" scheme [VerifierFunc].
func rsaPSSVerify(key *Key, payload io.Reader, sig []byte) (bool, error) {
	if err := checkKeySchemeID(key, ksidRSASSA_PSS_SHA256); err != nil {
		return false, err
	}
	publicKey, signOpts, err := keyToCrypto(key)
	if err != nil {
		return false, err
	}
	// [signatures.LoadVerifier] produces an RSA PKCS#1v1.5 verifier.
	rsaPssPublicKey, ok1 := publicKey.(*rsa.PublicKey)
	rsaPssOptions, ok2 := signOpts.(*rsa.PSSOptions)
	if !ok1 || !ok2 {
		return false, &ErrType{Msg: "failed to convert public key to RSA PSS key"}
	}
	verifier, err := signature.LoadRSAPSSVerifier(rsaPssPublicKey, signOpts.HashFunc(), rsaPssOptions)
	if err != nil {
		return false, err
	}
	verifyErr := verifier.VerifySignature(bytes.NewReader(sig), payload)
	return verifyErr == nil, nil
}

// extractMLDSAVersion extracts the version byte from a TUF ML-DSA scheme.
// e.g. "ml-dsa-44/1" -> 1
func extractMLDSAVersion(scheme string) (byte, error) {
	parts := strings.Split(scheme, "/")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "ml-dsa-") {
		return 0, fmt.Errorf("invalid ML-DSA scheme format: %s", scheme)
	}
	v, err := strconv.Atoi(parts[1])
	if err != nil || v < 1 || v > 255 {
		return 0, fmt.Errorf("invalid ML-DSA version in scheme: %s", scheme)
	}
	return byte(v), nil
}

func mldsaPrepare(key *Key, payload io.Reader) (io.ReadCloser, error) {
	// Make sure we don't act on some other signature scheme.
	if err := checkKeySchemeID(key,
		ksidMLDSA44v1,
		ksidMLDSA65v1,
		ksidMLDSA87v1); err != nil {
		return nil, err
	}
	// Convert the payload to the format defined in TAP-21.
	version, err := extractMLDSAVersion(key.Scheme)
	if err != nil {
		return nil, err
	}
	hasher := sha512.New()
	if _, err := io.Copy(hasher, payload); err != nil {
		return nil, fmt.Errorf("hash signed payload for ML-DSAv%d: %w", version, err)
	}
	mldsaPayload := bytes.NewBuffer(make([]byte, 0, 36))
	// "tuf" || byte(version) || hash(payload)
	mldsaPayload.WriteString("tuf")
	mldsaPayload.WriteByte(version)
	mldsaPayload.Write(hasher.Sum(nil))
	return io.NopCloser(mldsaPayload), nil
}

// genericVerify implements most key scheme verifiers as a small wrapper around
// [signature.Verifier].
func genericVerify(key *Key, payload io.Reader, sig []byte) (bool, error) {
	publicKey, signOpts, err := keyToCrypto(key)
	if err != nil {
		return false, err
	}
	verifier, err := signature.LoadVerifier(publicKey, signOpts.HashFunc())
	if err != nil {
		return false, err
	}
	verifyErr := verifier.VerifySignature(bytes.NewReader(sig), payload)
	return verifyErr == nil, nil
}

func init() {
	// rsassa-pss-sha256
	mustRegisterKeyScheme(ksidRSASSA_PSS_SHA256, WithVerifier(rsaPSSVerify))
	// ml-dsa-{44,65,87}/1
	mustRegisterKeyScheme(ksidMLDSA44v1,
		WithPrepare(mldsaPrepare), WithVerifier(genericVerify))
	mustRegisterKeyScheme(ksidMLDSA65v1,
		WithPrepare(mldsaPrepare), WithVerifier(genericVerify))
	mustRegisterKeyScheme(ksidMLDSA87v1,
		WithPrepare(mldsaPrepare), WithVerifier(genericVerify))
	// ecdsa-sha2-nistp{256,384}
	mustRegisterKeyScheme(ksidECDSA_SHA2_P256, WithVerifier(genericVerify))
	mustRegisterKeyScheme(ksidECDSA_SHA2_P384, WithVerifier(genericVerify))
	mustRegisterKeyScheme(ksidECDSA_SHA2_P256_COMPAT, WithVerifier(genericVerify))
	// ed25519
	mustRegisterKeyScheme(ksidEd25519, WithVerifier(genericVerify))
}
