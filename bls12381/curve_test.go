package bls12381_test

import (
	"context"
	"math/big"
	"testing"

	bls12381 "github.com/iden3/go-merkletree-sql/bls12381/v2"
	merkletree "github.com/iden3/go-merkletree-sql/v2"
	"github.com/iden3/go-merkletree-sql/v2/db/memory"
	"github.com/stretchr/testify/require"
)

// The oracle: roots and siblings produced by the circuits repository's
// host-side sparse merkle tree, test/host/smt.js buildSMTFor(curveName),
// which is circomlibjs' SMT with hash0 = poseidon([l, r]) and
// hash1 = poseidon([k, v, 1]) over the named curve. Those are exactly
// Curve.HashElems and Curve.LeafKey here, so a difference in any number
// below means the Go tree and the circuits no longer agree.
//
// Inserts, in order: (1, 10), (2, 20), (7, 70) into a tree of 10 levels.
// Roots are listed after each insert; siblings are those of key 7, in
// Proof.AllSiblings order.
const oracleMaxLevels = 10

var oracleInserts = [][2]int64{{1, 10}, {2, 20}, {7, 70}}

// bigValue is a value only that curve's field accepts: modulus - 1. On
// BLS12-381 it exceeds the BN254 modulus, so any site that range-checks or
// hashes it with BN254 fails rather than quietly agreeing.
var oracle = []struct {
	curve    *merkletree.Curve
	roots    []string
	siblings []string
	bigValue *big.Int
}{
	{
		curve:    merkletree.BN254,
		bigValue: new(big.Int).Sub(merkletree.BN254.Modulus(), big.NewInt(1)),
		roots: []string{
			"17745286145841574461080870515538432642488178426701997089182084200349283295644",
			"2243354727973194904208150097383675929225085167146388325102388445506045315681",
			"411077126263727265751904347674725979609399319520592990931011122500320882104",
		},
		siblings: []string{
			"7398415189647967895035437815563588268929825865390342290245057481027523700934",
			"17745286145841574461080870515538432642488178426701997089182084200349283295644",
		},
	},
	{
		curve:    bls12381.Curve,
		bigValue: new(big.Int).Sub(bls12381.Curve.Modulus(), big.NewInt(1)),
		roots: []string{
			"16373341135859600146739963883423408843106656035978369766016575718460532341332",
			"37284617642992486608546357742309557318341241546638187952071697141581375604808",
			"16740582383635463847209549531502134794737933526629890690058143514199338709057",
		},
		siblings: []string{
			"47891271127626168815522019446463574756483533484595137090860745552994517277335",
			"16373341135859600146739963883423408843106656035978369766016575718460532341332",
		},
	},
}

// serialStorage keeps nodes as bytes, the way the SQL storages do: a node
// read back from it carries no cached key. db/memory hands back the very
// *Node that was stored, so a test that only uses it cannot see a key that
// was cached under the wrong curve, or a hash site that reads the curve from
// the node instead of the tree. Those bugs would surface on Postgres alone.
// Every oracle assertion therefore runs over both storages.
type serialStorage struct {
	nodes map[string][]byte
	root  *merkletree.Hash
}

func newSerialStorage() *serialStorage {
	return &serialStorage{nodes: map[string][]byte{}}
}

func (s *serialStorage) Get(_ context.Context,
	k []byte) (*merkletree.Node, error) {
	v, ok := s.nodes[string(k)]
	if !ok {
		return nil, merkletree.ErrNotFound
	}
	return merkletree.NewNodeFromBytes(v)
}

func (s *serialStorage) Put(_ context.Context, k []byte,
	n *merkletree.Node) error {
	s.nodes[string(k)] = n.Value()
	return nil
}

func (s *serialStorage) GetRoot(context.Context) (*merkletree.Hash, error) {
	if s.root == nil {
		return nil, merkletree.ErrNotFound
	}
	root := *s.root
	return &root, nil
}

func (s *serialStorage) SetRoot(_ context.Context, h *merkletree.Hash) error {
	root := *h
	s.root = &root
	return nil
}

var storageKinds = []struct {
	name       string
	newStorage func() merkletree.Storage
}{
	{"memory", func() merkletree.Storage { return memory.NewMemoryStorage() }},
	{"serialized", func() merkletree.Storage { return newSerialStorage() }},
}

// TestOracle drives both curves from one test binary. If the curve leaked
// into package state instead of living on the tree, the second subtest would
// reproduce the first one's roots.
func TestOracle(t *testing.T) {
	ctx := context.Background()
	for _, tc := range oracle {
		tc := tc
		for _, sk := range storageKinds {
			sk := sk
			t.Run(tc.curve.Name()+"/"+sk.name, func(t *testing.T) {
				mt, err := tc.curve.NewMerkleTree(ctx, sk.newStorage(),
					oracleMaxLevels)
				require.NoError(t, err)
				require.Same(t, tc.curve, mt.Curve())

				for i, kv := range oracleInserts {
					require.NoError(t,
						mt.Add(ctx, big.NewInt(kv[0]), big.NewInt(kv[1])))
					require.Equal(t, tc.roots[i],
						mt.Root().BigInt().String(),
						"root after insert %d", i)
				}

				key := big.NewInt(oracleInserts[len(oracleInserts)-1][0])
				value := big.NewInt(oracleInserts[len(oracleInserts)-1][1])
				proof, gotValue, err := mt.GenerateProof(ctx, key, nil)
				require.NoError(t, err)
				require.True(t, proof.Existence)
				require.Equal(t, value, gotValue)
				require.Equal(t, tc.siblings, decimals(proof.AllSiblings()))

				require.True(t,
					tc.curve.VerifyProof(mt.Root(), proof, key, value))

				// Deleting in reverse must walk the roots back up the
				// oracle. Delete rebuilds middle nodes through a different
				// path than Add, so this covers hash sites Add never
				// reaches.
				for i := len(oracleInserts) - 1; i > 0; i-- {
					require.NoError(t,
						mt.Delete(ctx, big.NewInt(oracleInserts[i][0])))
					require.Equal(t, tc.roots[i-1],
						mt.Root().BigInt().String(),
						"root after deleting insert %d", i)
				}
			})
		}
	}
}

// TestBothCurvesInOneTree interleaves writes to a BN254 tree and a BLS12-381
// tree. Each must reach its own oracle root, which no amount of shared state
// would allow.
func TestBothCurvesInterleaved(t *testing.T) {
	ctx := context.Background()
	trees := make([]*merkletree.MerkleTree, len(oracle))
	for i, tc := range oracle {
		mt, err := tc.curve.NewMerkleTree(ctx, memory.NewMemoryStorage(),
			oracleMaxLevels)
		require.NoError(t, err)
		trees[i] = mt
	}
	for step, kv := range oracleInserts {
		for i, mt := range trees {
			require.NoError(t,
				mt.Add(ctx, big.NewInt(kv[0]), big.NewInt(kv[1])))
			require.Equal(t, oracle[i].roots[step],
				mt.Root().BigInt().String())
		}
	}
}

// Values of the BLS12-381 field that do not fit BN254. Both are taken from
// the oracle above: the second bls12381 root and its first sibling.
var aboveBN254 = []string{
	"37284617642992486608546357742309557318341241546638187952071697141581375604808",
	"47891271127626168815522019446463574756483533484595137090860745552994517277335",
}

// TestValuesAboveTheBN254Modulus covers the trap that makes this a binding
// and not a hash swap: a legal BLS12-381 value can exceed the BN254 modulus,
// and the BN254 range check would reject it.
func TestValuesAboveTheBN254Modulus(t *testing.T) {
	ctx := context.Background()
	for _, s := range aboveBN254 {
		v, ok := new(big.Int).SetString(s, 10)
		require.True(t, ok)
		require.Equal(t, 1, v.Cmp(merkletree.BN254.Modulus()),
			"test value must exceed the BN254 modulus")
		require.Equal(t, -1, v.Cmp(bls12381.Curve.Modulus()),
			"test value must be inside the BLS12-381 field")

		h, err := bls12381.Curve.NewHashFromBigInt(v)
		require.NoError(t, err)
		require.Equal(t, s, h.BigInt().String())

		fromString, err := bls12381.Curve.NewHashFromString(s)
		require.NoError(t, err)
		require.Equal(t, h.Hex(), fromString.Hex())

		_, err = merkletree.NewHashFromBigInt(v)
		require.ErrorContains(t, err, "bn254")
		_, err = merkletree.NewHashFromString(s)
		require.ErrorContains(t, err, "bn254")

		_, err = merkletree.BN254.HashElems(v, big.NewInt(1))
		require.Error(t, err)
		_, err = bls12381.Curve.HashElems(v, big.NewInt(1))
		require.NoError(t, err)
	}

	// The same values must survive a full round trip through the tree.
	key, ok := new(big.Int).SetString(aboveBN254[0], 10)
	require.True(t, ok)
	value, ok := new(big.Int).SetString(aboveBN254[1], 10)
	require.True(t, ok)

	mt, err := bls12381.Curve.NewMerkleTree(ctx, memory.NewMemoryStorage(), 40)
	require.NoError(t, err)
	require.NoError(t, mt.Add(ctx, key, value))

	gotKey, gotValue, _, err := mt.Get(ctx, key)
	require.NoError(t, err)
	require.Equal(t, key, gotKey)
	require.Equal(t, value, gotValue)

	proof, _, err := mt.GenerateProof(ctx, key, nil)
	require.NoError(t, err)
	require.True(t, bls12381.Curve.VerifyProof(mt.Root(), proof, key, value))

	// And BN254 must refuse them rather than hash them into a wrong tree.
	bnTree, err := merkletree.NewMerkleTree(ctx, memory.NewMemoryStorage(), 40)
	require.NoError(t, err)
	require.ErrorContains(t, bnTree.Add(ctx, key, value), "bn254")
}

// TestNodeKeyIsNotCachedAcrossCurves pins the one piece of state a node
// carries. A node parsed from storage has no curve of its own, so a key
// cached for one curve must never be served to another.
func TestNodeKeyIsNotCachedAcrossCurves(t *testing.T) {
	one, err := merkletree.NewHashFromBigInt(big.NewInt(1))
	require.NoError(t, err)
	ten, err := merkletree.NewHashFromBigInt(big.NewInt(10))
	require.NoError(t, err)

	for name, node := range map[string]*merkletree.Node{
		"leaf":   merkletree.NewNodeLeaf(one, ten),
		"middle": merkletree.NewNodeMiddle(one, ten),
	} {
		node := node
		t.Run(name, func(t *testing.T) {
			bn, err := merkletree.BN254.NodeKey(node)
			require.NoError(t, err)
			bls, err := bls12381.Curve.NodeKey(node)
			require.NoError(t, err)
			require.NotEqual(t, bn.Hex(), bls.Hex())

			// Asking again, in either order, still answers per curve.
			again, err := merkletree.BN254.NodeKey(node)
			require.NoError(t, err)
			require.Equal(t, bn.Hex(), again.Hex())
			againBls, err := bls12381.Curve.NodeKey(node)
			require.NoError(t, err)
			require.Equal(t, bls.Hex(), againBls.Hex())

			// Node.Key is the BN254 binding of the same computation.
			viaNode, err := node.Key()
			require.NoError(t, err)
			require.Equal(t, bn.Hex(), viaNode.Hex())
		})
	}
}

// TestLeafKeyMatchesNodeKey keeps the two public ways of asking for a leaf
// key honest: they must be the same computation.
func TestLeafKeyMatchesNodeKey(t *testing.T) {
	one, err := bls12381.Curve.NewHashFromBigInt(big.NewInt(1))
	require.NoError(t, err)
	ten, err := bls12381.Curve.NewHashFromBigInt(big.NewInt(10))
	require.NoError(t, err)

	fromLeafKey, err := bls12381.Curve.LeafKey(one, ten)
	require.NoError(t, err)
	fromNodeKey, err := bls12381.Curve.NodeKey(
		merkletree.NewNodeLeaf(one, ten))
	require.NoError(t, err)
	require.Equal(t, fromLeafKey.Hex(), fromNodeKey.Hex())
}

func decimals(hs []*merkletree.Hash) []string {
	ss := make([]string, len(hs))
	for i, h := range hs {
		ss[i] = h.BigInt().String()
	}
	return ss
}

// TestCurveReachesEveryHashSite drives the public API that TestOracle does
// not: Update, Delete deep enough to rebuild a path, Snapshot, AddEntry,
// AddAndGetCircomProof, non-existence proofs and GenerateSCVerifierProof.
//
// Every assertion is differential. The same operations run on a BN254 tree
// and a BLS12-381 tree, and each BLS result must differ from its BN254
// twin, because the two Poseidons differ. Any hash site that reaches for
// the BN254 curve instead of the tree's own therefore makes a BLS value
// equal its BN254 twin, and fails here. Keys above the BN254 modulus cover
// the range checks the same way.
func TestCurveReachesEveryHashSite(t *testing.T) {
	ctx := context.Background()

	// Above the BN254 modulus, inside the BLS12-381 field. A BN254 range
	// check rejects it, so any site that uses the wrong curve errors out.
	bigKey, ok := new(big.Int).SetString(aboveBN254[0], 10)
	require.True(t, ok)

	for _, sk := range storageKinds {
		sk := sk
		t.Run(sk.name, func(t *testing.T) {
			roots := map[string]string{}

			for _, tc := range oracle {
				curve := tc.curve
				mt, err := curve.NewMerkleTree(ctx, sk.newStorage(), 40)
				require.NoError(t, err)

				// Enough leaves to force deep paths, so Delete and Update
				// rebuild through recalculatePathUntilRoot.
				for i := int64(1); i <= 8; i++ {
					require.NoError(t,
						mt.Add(ctx, big.NewInt(i), big.NewInt(i*100)))
				}

				// Update an existing leaf. The value is above the BN254
				// modulus on BLS12-381, so a BN254 range check or a BN254
				// hash of the value fails instead of silently agreeing.
				_, err = mt.Update(ctx, big.NewInt(3), tc.bigValue)
				require.NoError(t, err)

				// AddEntry hashes the whole Entry through the curve.
				var e merkletree.Entry
				e.Data[0] = merkletree.NewElemBytesFromBigInt(big.NewInt(11))
				e.Data[4] = merkletree.NewElemBytesFromBigInt(tc.bigValue)
				require.NoError(t, mt.AddEntry(ctx, &e))

				// The leaf must sit at the index this curve's Poseidon
				// gives. A differential root check cannot see this: if
				// AddEntry hashed the index with BN254 the two roots would
				// still differ, they would just both be wrong.
				hi, err := curve.HashElems(
					merkletree.ElemBytesToBigInts(e.Index())...)
				require.NoError(t, err)
				entProof, _, err := mt.GenerateProof(ctx, hi.BigInt(), nil)
				require.NoError(t, err)
				require.True(t, entProof.Existence,
					"AddEntry did not place the leaf at this curve's hIndex")

				// AddAndGetCircomProof: what testvectorgen generates.
				cp, err := mt.AddAndGetCircomProof(ctx,
					big.NewInt(9), tc.bigValue)
				require.NoError(t, err)
				require.Equal(t, mt.Root(), cp.NewRoot)

				// Snapshot must keep the curve of the tree it came from.
				snap, err := mt.Snapshot(ctx, mt.Root())
				require.NoError(t, err)
				require.Same(t, curve, snap.Curve())
				snapProof, _, err := snap.GenerateProof(ctx, big.NewInt(3), nil)
				require.NoError(t, err)
				require.True(t, curve.VerifyProof(snap.Root(), snapProof,
					big.NewInt(3), tc.bigValue))

				// Non-existence proof with a NodeAux, which hashes the aux
				// leaf through a branch TestOracle never takes.
				neProof, _, err := mt.GenerateProof(ctx, big.NewInt(17), nil)
				require.NoError(t, err)
				require.False(t, neProof.Existence)
				require.NotNil(t, neProof.NodeAux)
				require.True(t, curve.VerifyProof(mt.Root(), neProof,
					big.NewInt(17), big.NewInt(0)))

				// Delete rebuilds the path up to the root.
				require.NoError(t, mt.Delete(ctx, big.NewInt(9)))
				require.NoError(t, mt.Delete(ctx, big.NewInt(5)))

				// GenerateSCVerifierProof hashes key and value itself.
				scp, err := mt.GenerateSCVerifierProof(ctx, big.NewInt(3), nil)
				require.NoError(t, err)
				require.Equal(t, "3", scp.Key.BigInt().String())

				// RootFromProof must rebuild the root the tree reports.
				p, _, err := mt.GenerateProof(ctx, big.NewInt(3), nil)
				require.NoError(t, err)
				rebuilt, err := curve.RootFromProof(p, big.NewInt(3),
					tc.bigValue)
				require.NoError(t, err)
				require.Equal(t, mt.Root().BigInt().String(),
					rebuilt.BigInt().String())

				roots[curve.Name()] = mt.Root().BigInt().String()
			}

			// The whole sequence must land on different roots per curve.
			require.NotEqual(t, roots["bn254"], roots["bls12381"],
				"both curves produced the same root, so a hash site is "+
					"using one curve for both")
		})
	}

	// A key above the BN254 modulus: BLS accepts it through Add, Update,
	// Delete and proof generation; BN254 rejects it at every one.
	t.Run("above-bn254-modulus", func(t *testing.T) {
		mt, err := bls12381.Curve.NewMerkleTree(ctx,
			memory.NewMemoryStorage(), 40)
		require.NoError(t, err)
		require.NoError(t, mt.Add(ctx, bigKey, big.NewInt(1)))
		_, err = mt.Update(ctx, bigKey, big.NewInt(2))
		require.NoError(t, err)
		p, _, err := mt.GenerateProof(ctx, bigKey, nil)
		require.NoError(t, err)
		require.True(t,
			bls12381.Curve.VerifyProof(mt.Root(), p, bigKey, big.NewInt(2)))
		require.NoError(t, mt.Delete(ctx, bigKey))

		bn, err := merkletree.NewMerkleTree(ctx, memory.NewMemoryStorage(), 40)
		require.NoError(t, err)
		require.Error(t, bn.Add(ctx, bigKey, big.NewInt(1)))
	})
}
