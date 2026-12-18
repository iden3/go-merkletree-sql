// Package bls12381 binds go-merkletree-sql to the scalar field of the
// BLS12-381 curve.
//
// Import it only where you need that curve. It pulls in the BLS12-381
// Poseidon constant table, some twenty-five thousand lines that are parsed
// when the program starts; a program that stays on BN254 should not pay for
// it, which is why this binding is a package of its own rather than part of
// github.com/iden3/go-merkletree-sql/v2.
package bls12381

import (
	poseidon "github.com/iden3/go-iden3-crypto/v2/bls12381"
	"github.com/iden3/go-iden3-crypto/v2/bls12381/field"
	merkletree "github.com/iden3/go-merkletree-sql/v2"
)

// Curve is the BLS12-381 scalar field. Use it wherever you would use
// merkletree.BN254:
//
//	mt, err := bls12381.Curve.NewMerkleTree(ctx, storage, 40)
//	err = mt.Add(ctx, key, value)
//	ok := bls12381.Curve.VerifyProof(mt.Root(), proof, key, value)
//
// Trees over this curve and over BN254 can be used side by side in one
// process.
var Curve = merkletree.NewCurve("bls12381", field.Modulus(), poseidon.Hash)
