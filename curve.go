package merkletree

import (
	"fmt"
	"math/big"

	"github.com/iden3/go-iden3-crypto/v2/constants"
	"github.com/iden3/go-iden3-crypto/v2/poseidon"
)

// Curve is the scalar field a MerkleTree hashes in. It holds the only two
// things that differ between curves, the order of the field and the Poseidon
// permutation over it, and derives from them every hash and every range check
// the tree performs.
//
// A Curve is immutable and safe for concurrent use. Build one per curve for
// the life of the program and pass it around. Trees over different curves can
// run side by side in one process; nothing about the curve is global.
type Curve struct {
	name    string
	modulus *big.Int
	hash    func([]*big.Int) (*big.Int, error)
}

// BN254 is the scalar field of the BN254 (alt_bn128) curve. It is the field
// the package-level HashElems, LeafKey, NewHashFromBigInt, NewMerkleTree,
// Node.Key, RootFromProof and VerifyProof work in.
var BN254 = NewCurve("bn254", constants.Q, poseidon.Hash)

// NewCurve binds the tree to the scalar field of the given order, whose
// Poseidon permutation is hash. The name appears in out-of-field errors.
//
// Bindings for curves other than BN254 live in their own module so that a
// program which does not use one does not link its constant table. See
// github.com/iden3/go-merkletree-sql/bls12381/v2.
func NewCurve(name string, modulus *big.Int,
	hash func([]*big.Int) (*big.Int, error)) *Curve {
	return &Curve{
		name:    name,
		modulus: new(big.Int).Set(modulus),
		hash:    hash,
	}
}

// Name returns the curve name passed to NewCurve.
func (c *Curve) Name() string {
	return c.name
}

// Modulus returns a copy of the order of the scalar field.
func (c *Curve) Modulus() *big.Int {
	return new(big.Int).Set(c.modulus)
}

// inField reports whether v is a canonical element of the scalar field.
func (c *Curve) inField(v *big.Int) bool {
	return v != nil && v.Sign() >= 0 && v.Cmp(c.modulus) < 0
}

// inFieldAll reports whether every value is a canonical field element.
func (c *Curve) inFieldAll(vs []*big.Int) bool {
	for _, v := range vs {
		if !c.inField(v) {
			return false
		}
	}
	return true
}

// errNotInField reports a value that does not fit the curve's scalar field.
// It names the curve, because the usual cause is a value from another one.
func (c *Curve) errNotInField(what string) error {
	return fmt.Errorf("%s: value not inside the %s finite field", what, c.name)
}

// HashElems hashes the elements with the curve's Poseidon permutation. The
// key of a middle node is HashElems(left, right).
func (c *Curve) HashElems(elems ...*big.Int) (*Hash, error) {
	h, err := c.hash(elems)
	if err != nil {
		return nil, err
	}
	return c.NewHashFromBigInt(h)
}

// LeafKey computes the key of a leaf node from the hIndex and hValue of its
// entry.
func (c *Curve) LeafKey(k, v *Hash) (*Hash, error) {
	return c.HashElems(k.BigInt(), v.BigInt(), big.NewInt(1))
}

// NewHashFromBigInt returns the Hash holding b, which must be an element of
// the curve's scalar field. Use it instead of the package-level
// NewHashFromBigInt for any value outside BN254: the BLS12-381 field is
// larger, so values legal there are rejected by the BN254 check.
func (c *Curve) NewHashFromBigInt(b *big.Int) (*Hash, error) {
	if !c.inField(b) {
		return nil, c.errNotInField("NewHashFromBigInt")
	}
	r := &Hash{}
	copy(r[:], SwapEndianness(b.Bytes()))
	return r, nil
}

// NewHashFromString returns the Hash holding the decimal string, which must
// be an element of the curve's scalar field.
//
// Hash.UnmarshalText, and so encoding/json, parses in the BN254 field and
// has no curve to ask; use this instead for values of a larger field.
func (c *Curve) NewHashFromString(s string) (*Hash, error) {
	bi, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, fmt.Errorf("Can not parse string to Hash")
	}
	return c.NewHashFromBigInt(bi)
}
