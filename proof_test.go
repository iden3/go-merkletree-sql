package merkletree_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"testing"

	blsfield "github.com/iden3/go-iden3-crypto/v2/bls12381/field"
	"github.com/iden3/go-merkletree-sql/v2"
	"github.com/iden3/go-merkletree-sql/v2/db/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProof_MarshalJSON(t *testing.T) {
	db := memory.NewMemoryStorage()
	ctx := context.Background()
	mt, err := merkletree.NewMerkleTree(ctx, db, 40)
	require.NoError(t, err)

	_ = mt.Add(ctx, big.NewInt(0x0001), big.NewInt(2))
	_ = mt.Add(ctx, big.NewInt(0x0011), big.NewInt(8))
	proof, _, err := mt.GenerateProof(ctx, big.NewInt(1), mt.Root())
	require.NoError(t, err)

	expected := `{"existence":true,"siblings":["0","0","0","0","13167809686468103484252970188077542812117386492167015186848701688893624465068"]}` //nolint:lll

	jsonProof, err := proof.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof))

	jsonProof2, err := json.Marshal(proof)
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof2))

	var p merkletree.Proof
	err = json.Unmarshal(jsonProof, &p)
	require.NoError(t, err)

	assert.Equal(t, proof.AllSiblings(), p.AllSiblings())
	assert.Equal(t, proof.NodeAux, p.NodeAux)
	assert.Equal(t, proof.Existence, p.Existence)

	valid := merkletree.VerifyProof(mt.Root(), proof, big.NewInt(1), big.NewInt(2))
	assert.True(t, valid)

	valid = merkletree.VerifyProof(mt.Root(), &p, big.NewInt(1), big.NewInt(2))
	assert.True(t, valid)
}

func TestProof_MarshalJSON_NonInclusionProofWithoutNodeAux(t *testing.T) {
	db := memory.NewMemoryStorage()
	ctx := context.Background()
	mt, err := merkletree.NewMerkleTree(ctx, db, 40)
	require.NoError(t, err)

	_ = mt.Add(ctx, big.NewInt(1), big.NewInt(2))
	_ = mt.Add(ctx, big.NewInt(2), big.NewInt(8))
	_ = mt.Add(ctx, big.NewInt(3), big.NewInt(8))
	_ = mt.Add(ctx, big.NewInt(17), big.NewInt(8))
	_ = mt.Add(ctx, big.NewInt(18), big.NewInt(8))
	_ = mt.Add(ctx, big.NewInt(19), big.NewInt(8))

	expected := `{"existence":false,"siblings":["11445591970430686524669302036672429838422356071483318076578901368167305782934","0","19623034175990655567331847335376057032468128626960956120127301863642129702078"]}` //nolint:lll

	proof, _, err := mt.GenerateProof(ctx, big.NewInt(6), mt.Root())
	require.NoError(t, err)
	jsonProof, err := proof.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof))

	// gives the same proof
	proof, _, err = mt.GenerateProof(ctx, big.NewInt(14), mt.Root())
	require.NoError(t, err)
	jsonProof, err = proof.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof))

	// gives the same proof
	proof, _, err = mt.GenerateProof(ctx, big.NewInt(22), mt.Root())
	require.NoError(t, err)
	jsonProof, err = proof.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof))

	// gives the same proof
	proof, _, err = mt.GenerateProof(ctx, big.NewInt(30), mt.Root())
	require.NoError(t, err)
	jsonProof, err = proof.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof))

	// gives the same proof
	proof, _, err = mt.GenerateProof(ctx, big.NewInt(38), mt.Root())
	require.NoError(t, err)
	jsonProof, err = proof.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof))

	// gives the same proof
	proof, _, err = mt.GenerateProof(ctx, big.NewInt(46), mt.Root())
	require.NoError(t, err)
	jsonProof, err = proof.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof))

	//fmt.Println(string(jsonProof))

	jsonProof2, err := json.Marshal(proof)
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof2))

	var p merkletree.Proof
	err = json.Unmarshal(jsonProof, &p)
	require.NoError(t, err)

	assert.Equal(t, proof.AllSiblings(), p.AllSiblings())
	assert.Equal(t, proof.NodeAux, p.NodeAux)
	assert.Equal(t, proof.Existence, p.Existence)

	valid := merkletree.VerifyProof(mt.Root(), proof, big.NewInt(6), big.NewInt(0))
	assert.True(t, valid)

	valid = merkletree.VerifyProof(mt.Root(), &p, big.NewInt(6), big.NewInt(0))
	assert.True(t, valid)
}

func TestProof_MarshalJSON_NonInclusionProofWithNodeAux(t *testing.T) {
	db := memory.NewMemoryStorage()
	ctx := context.Background()
	mt, err := merkletree.NewMerkleTree(ctx, db, 40)
	require.NoError(t, err)

	_ = mt.Add(ctx, big.NewInt(1), big.NewInt(2)) // 1 0b000001
	_ = mt.Add(ctx, big.NewInt(3), big.NewInt(8)) // 3 0b000011
	_ = mt.Add(ctx, big.NewInt(7), big.NewInt(8)) // 7 0b000111
	_ = mt.Add(ctx, big.NewInt(9), big.NewInt(8)) // 9 0b001001

	//nolint:lll
	expected := `{"existence":false,"siblings":["0","12166698708103333637493481507263348370172773813051235807348785759284762677336","7750564177398573185975752951631372712868228752107043582052272719841058100111"],"node_aux":{"key":"3","value":"8"}}`

	proof, _, err := mt.GenerateProof(ctx, big.NewInt(11), mt.Root()) // 11 0b001011
	require.NoError(t, err)
	jsonProof, err := proof.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof))

	//fmt.Println(string(jsonProof))

	jsonProof2, err := json.Marshal(proof)
	require.NoError(t, err)
	assert.JSONEq(t, expected, string(jsonProof2))

	var p merkletree.Proof
	err = json.Unmarshal(jsonProof, &p)
	require.NoError(t, err)

	assert.Equal(t, proof.AllSiblings(), p.AllSiblings())
	assert.Equal(t, proof.NodeAux, p.NodeAux)
	assert.Equal(t, proof.Existence, p.Existence)

	valid := merkletree.VerifyProof(mt.Root(), proof, big.NewInt(11), big.NewInt(0))
	assert.True(t, valid)

	valid = merkletree.VerifyProof(mt.Root(), &p, big.NewInt(11), big.NewInt(0))
	assert.True(t, valid)
}

func TestProof_UnmarshalJSON_NonInclusionProofWithNodeAuxAllSiblings(t *testing.T) {
	db := memory.NewMemoryStorage()
	ctx := context.Background()
	mt, err := merkletree.NewMerkleTree(ctx, db, 40)
	require.NoError(t, err)

	_ = mt.Add(ctx, big.NewInt(1), big.NewInt(2)) // 1 0b000001
	_ = mt.Add(ctx, big.NewInt(3), big.NewInt(8)) // 3 0b000011
	_ = mt.Add(ctx, big.NewInt(7), big.NewInt(8)) // 7 0b000111
	_ = mt.Add(ctx, big.NewInt(9), big.NewInt(8)) // 9 0b001001

	//nolint:lll
	given := `{ "existence": false, "siblings": [ "0", "12166698708103333637493481507263348370172773813051235807348785759284762677336", "7750564177398573185975752951631372712868228752107043582052272719841058100111", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0" ], "node_aux": { "key": "3", "value": "8" }}`

	proof, _, err := mt.GenerateProof(ctx, big.NewInt(11), mt.Root()) // 11 0b001011
	require.NoError(t, err)

	var p merkletree.Proof
	err = json.Unmarshal([]byte(given), &p)
	require.NoError(t, err)

	assert.Equal(t, proof.AllSiblings(), p.AllSiblings())
	assert.Equal(t, proof.NodeAux, p.NodeAux)
	assert.Equal(t, proof.Existence, p.Existence)

	valid := merkletree.VerifyProof(mt.Root(), proof, big.NewInt(11), big.NewInt(0))
	assert.True(t, valid)

	valid = merkletree.VerifyProof(mt.Root(), &p, big.NewInt(11), big.NewInt(0))
	assert.True(t, valid)
}

// blsCurve is the BLS12-381 scalar field. It is built here with NewCurve so
// that the root module does not depend on the bls12381 submodule. Decoding
// never hashes, so the permutation is not needed.
var blsCurve = merkletree.NewCurve("bls12381", blsfield.Modulus(),
	func([]*big.Int) (*big.Int, error) {
		return nil, errors.New("hash is not used by these tests")
	})

// bn254Order is the order of the BN254 scalar field.
var bn254Order = merkletree.BN254.Modulus()

// aboveBN254 returns a BLS12-381 field element above the BN254 order. n
// tells elements apart.
func aboveBN254(t *testing.T, n int64) *merkletree.Hash {
	t.Helper()
	v := new(big.Int).Add(bn254Order, big.NewInt(n))
	require.True(t, v.Cmp(bn254Order) >= 0)
	h, err := blsCurve.NewHashFromBigInt(v)
	require.NoError(t, err)
	return h
}

// blsProofAboveBN254 returns a BLS12-381 proof whose siblings, and node_aux
// when existence is false, are above the BN254 order.
func blsProofAboveBN254(t *testing.T, existence bool) *merkletree.Proof {
	t.Helper()
	siblings := []*merkletree.Hash{aboveBN254(t, 1), &merkletree.HashZero,
		aboveBN254(t, 2), aboveBN254(t, 3)}
	var aux *merkletree.NodeAux
	if !existence {
		aux = &merkletree.NodeAux{Key: aboveBN254(t, 4),
			Value: aboveBN254(t, 5)}
	}
	proof, err := merkletree.NewProofFromData(existence, siblings, aux)
	require.NoError(t, err)
	return proof
}

func TestCurve_ProofFromJSON_BLS12381(t *testing.T) {
	for _, existence := range []bool{true, false} {
		proof := blsProofAboveBN254(t, existence)
		data, err := json.Marshal(proof)
		require.NoError(t, err)

		decoded, err := blsCurve.ProofFromJSON(data)
		require.NoError(t, err)
		assert.Equal(t, proof, decoded)
		assert.Equal(t, proof.Bytes(), decoded.Bytes())

		// encoding/json parses in BN254 and rejects the same bytes.
		var viaStd merkletree.Proof
		assert.Error(t, json.Unmarshal(data, &viaStd))
		_, err = merkletree.BN254.ProofFromJSON(data)
		assert.Error(t, err)
	}
}

func TestCurve_ProofFromJSON_BN254MatchesUnmarshalJSON(t *testing.T) {
	db := memory.NewMemoryStorage()
	ctx := context.Background()
	mt, err := merkletree.NewMerkleTree(ctx, db, 40)
	require.NoError(t, err)
	for _, i := range []int64{1, 2} {
		require.NoError(t, mt.Add(ctx, big.NewInt(i), big.NewInt(8)))
	}

	// 1 exists, 3 ends on the leaf of 1 and so carries node_aux, 4 ends on an
	// empty branch.
	sawAux := false
	for _, key := range []int64{1, 3, 4} {
		proof, _, err := mt.GenerateProof(ctx, big.NewInt(key), mt.Root())
		require.NoError(t, err)
		sawAux = sawAux || proof.NodeAux != nil
		data, err := json.Marshal(proof)
		require.NoError(t, err)

		var viaStd merkletree.Proof
		require.NoError(t, json.Unmarshal(data, &viaStd))
		viaCurve, err := merkletree.BN254.ProofFromJSON(data)
		require.NoError(t, err)
		assert.Equal(t, &viaStd, viaCurve)
		assert.Equal(t, proof.Bytes(), viaCurve.Bytes())
	}
	require.True(t, sawAux, "no proof carried node_aux")
}

func TestCurve_ProofFromJSON_NodeAux(t *testing.T) {
	proof := blsProofAboveBN254(t, false)
	data, err := json.Marshal(proof)
	require.NoError(t, err)
	require.Contains(t, string(data), `"node_aux"`)

	decoded, err := blsCurve.ProofFromJSON(data)
	require.NoError(t, err)
	require.NotNil(t, decoded.NodeAux)
	assert.Equal(t, proof.NodeAux.Key, decoded.NodeAux.Key)
	assert.Equal(t, proof.NodeAux.Value, decoded.NodeAux.Value)

	outside := new(big.Int).Add(blsCurve.Modulus(), big.NewInt(1))

	t.Run("out of field node_aux value", func(t *testing.T) {
		bad := fmt.Sprintf(
			`{"existence":false,"siblings":[],"node_aux":{"key":"1","value":"%s"}}`,
			outside)
		_, err := blsCurve.ProofFromJSON([]byte(bad))
		require.ErrorContains(t, err, "node_aux.value")
	})

	t.Run("out of field node_aux key", func(t *testing.T) {
		bad := fmt.Sprintf(
			`{"existence":false,"siblings":[],"node_aux":{"key":"%s","value":"1"}}`,
			outside)
		_, err := blsCurve.ProofFromJSON([]byte(bad))
		require.ErrorContains(t, err, "node_aux.key")
	})

	t.Run("incomplete node_aux", func(t *testing.T) {
		_, err := blsCurve.ProofFromJSON(
			[]byte(`{"existence":false,"node_aux":{"key":"1"}}`))
		require.ErrorContains(t, err, "node_aux")
	})
}

func TestCurve_ProofFromJSON_OutOfFieldSiblingNamesIndex(t *testing.T) {
	outside := new(big.Int).Add(blsCurve.Modulus(), big.NewInt(1))
	data := fmt.Sprintf(`{"existence":true,"siblings":["1","0","%s"]}`, outside)

	_, err := blsCurve.ProofFromJSON([]byte(data))
	require.ErrorContains(t, err, "siblings[2]")
	require.ErrorContains(t, err, "bls12381")

	_, err = blsCurve.ProofFromJSON(
		[]byte(`{"existence":true,"siblings":["1","not a number"]}`))
	require.ErrorContains(t, err, "siblings[1]")
}

func TestCurve_ProofFromJSON_AbsentSiblings(t *testing.T) {
	for _, data := range []string{
		`{"existence":false}`,
		`{"existence":false,"siblings":null}`,
		`{"existence":false,"siblings":[]}`,
	} {
		var viaStd merkletree.Proof
		require.NoError(t, json.Unmarshal([]byte(data), &viaStd))
		viaCurve, err := blsCurve.ProofFromJSON([]byte(data))
		require.NoError(t, err)
		assert.Equal(t, &viaStd, viaCurve)
		assert.Empty(t, viaCurve.AllSiblings())
	}
}
