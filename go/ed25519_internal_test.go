// SPDX-License-Identifier: MIT

package lantern

import (
	"crypto/ed25519"
	"crypto/sha512"
	"fmt"
	"math/big"
	"math/rand"
	"testing"
)

// encoded is y in 32 little-endian bytes, with the sign bit of x.
func encoded(y *big.Int, sign byte) []byte {
	out := y.FillBytes(make([]byte, 32))
	for i := range 16 {
		out[i], out[31-i] = out[31-i], out[i]
	}
	out[31] |= sign << 7
	return out
}

// secret is the reduced scalar of a private key, and its public key.
func secret(seed byte) (*big.Int, ed25519.PublicKey) {
	key := ed25519.NewKeyFromSeed([]byte(fmt.Sprintf("%032d", seed)))
	h := sha512.Sum512(key.Seed())
	h[0] &= 248
	h[31] = h[31]&63 | 64
	return new(big.Int).Mod(littleEndian(h[:32]), curveL), key.Public().(ed25519.PublicKey)
}

// The encodings around 0 and p, where canonical and not meet.
func edgeEncodings() (all [][]byte, canonical []bool) {
	one, last := big.NewInt(1), new(big.Int).Sub(curveP, big.NewInt(1))
	for i := int64(-300); i < 300; i++ {
		y := big.NewInt(i)
		if i < 0 {
			y.Add(curveP, big.NewInt(i+19)) // p - 281 to p + 18, the highest 255 bits hold
		}
		for sign := range byte(2) {
			noSign := sign == 1 && (y.Cmp(one) == 0 || y.Cmp(last) == 0)
			all, canonical = append(all, encoded(y, sign)), append(canonical, y.Cmp(curveP) < 0 && !noSign)
		}
	}
	return all, canonical
}

func TestCanonicalForm(t *testing.T) {
	all, canonical := edgeEncodings()
	for i, enc := range all {
		if canonicalForm(enc) != canonical[i] {
			t.Errorf("%x: canonical %v, want %v", enc, !canonical[i], canonical[i])
		}
		if decodesCanonically(enc) && !canonicalForm(enc) {
			t.Errorf("%x: the two checks differ", enc)
		}
	}
}

// VerifyEd25519 answers as the strict checks and then the equation, which it does not run one after the other
// (L-8.4-4).
func TestVerifyAnswersAsTheStrictChecksAndTheEquation(t *testing.T) {
	message := []byte("a request of Mira's console")
	accepted, refusedHereAlone := 0, 0
	check := func(name string, public, signature []byte) {
		t.Helper()
		equation := ed25519.Verify(public, message, signature)
		want := StrictlyEncoded(public, signature) && equation
		if got := VerifyEd25519(public, message, signature); got != want {
			t.Errorf("%s: verifies %v, want %v (key %x, signature %x)", name, got, want, public, signature)
		}
		if want {
			accepted++
		} else if equation {
			refusedHereAlone++
		}
	}
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	public, good := key.Public().(ed25519.PublicKey), ed25519.Sign(key, message)
	check("good", public, good)
	if accepted != 1 {
		t.Fatal("a good signature is refused")
	}
	for bit := range 512 {
		bad := append([]byte(nil), good...)
		bad[bit/8] ^= 1 << (bit % 8)
		check("a bit of the signature", public, bad)
		if bit < 256 {
			other := append([]byte(nil), public...)
			other[bit/8] ^= 1 << (bit % 8)
			check("a bit of the key", other, good)
		}
	}
	over := new(big.Int).Add(littleEndian(good[32:]), curveL)
	check("S + L", public, append(append([]byte(nil), good[:32]...), encoded(over, 0)...))

	edges, _ := edgeEncodings()
	for h := range smallOrder {
		edges = append(edges, []byte(h))
	}
	rng := rand.New(rand.NewSource(1)) //nolint:gosec // the same cases at each run
	for range 200 {
		enc := make([]byte, 32)
		rng.Read(enc)
		edges = append(edges, enc)
	}
	a, signer := secret(1)
	s, commitment := secret(2)
	for _, enc := range edges {
		// As R, with S = k·a: satisfies the equation if enc is the point 0.
		k := sha512.New()
		k.Write(enc)
		k.Write(signer)
		k.Write(message)
		sum := new(big.Int).Mul(littleEndian(k.Sum(nil)), a)
		check("as R", signer, append(append([]byte(nil), enc...), encoded(sum.Mod(sum, curveL), 0)...))
		// As the key, with R = s·B and S = s: satisfies it if enc is the point 0, and by chance for the small orders.
		check("as the key", enc, append(append([]byte(nil), commitment...), encoded(s, 0)...))
	}
	if refusedHereAlone < 3 {
		t.Fatalf("only %d cases that the equation alone takes: the test proves nothing", refusedHereAlone)
	}
}

func BenchmarkVerifyEd25519(b *testing.B) {
	key, message := ed25519.NewKeyFromSeed(make([]byte, 32)), make([]byte, 400)
	public, signature := key.Public().(ed25519.PublicKey), ed25519.Sign(key, message)
	for b.Loop() {
		if !VerifyEd25519(public, message, signature) {
			b.Fatal("refused")
		}
	}
}
