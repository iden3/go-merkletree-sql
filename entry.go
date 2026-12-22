package merkletree

import "encoding/hex"

// Entry is the generic type that is stored in the MT.  The entry should not be
// modified after creating because the cached hIndex and hValue won't be
// updated.
type Entry struct {
	Data Data
	// hIndex is a cache used to avoid recalculating hIndex
	hIndex *Hash
	// hValue is a cache used to avoid recalculating hValue
	hValue *Hash
}

type Entrier interface {
	Entry() *Entry
}

func (e *Entry) Index() []ElemBytes {
	return e.Data[:IndexLen]
}

func (e *Entry) Value() []ElemBytes {
	return e.Data[IndexLen:]
}

// HIndex calculates the hash of the Index of the Entry in the BN254 scalar
// field, used to find the path from the root to the leaf in the MT.
func (e *Entry) HIndex() (*Hash, error) {
	var err error
	if e.hIndex == nil { // Cache the hIndex.
		hIndex, err := HashElems(ElemBytesToBigInts(e.Index())...)
		if err != nil {
			return nil, err
		}
		e.hIndex = hIndex
	}
	return e.hIndex, err
}

// HValue calculates the hash of the Value of the Entry in the BN254 scalar
// field.
func (e *Entry) HValue() (*Hash, error) {
	var err error
	if e.hValue == nil { // Cache the hValue.
		hValue, err := HashElems(ElemBytesToBigInts(e.Value())...)
		if err != nil {
			return nil, err
		}
		e.hValue = hValue
	}
	return e.hValue, err
}

// HiHv returns the HIndex and HValue of the Entry
func (e *Entry) HiHv() (*Hash, *Hash, error) {
	hi, err := e.HIndex()
	if err != nil {
		return nil, nil, err
	}
	hv, err := e.HValue()
	if err != nil {
		return nil, nil, err
	}

	return hi, hv, nil
}

func (e *Entry) Bytes() []byte {
	b := e.Data.Bytes()
	return b[:]
}

func (e1 *Entry) Equal(e2 *Entry) bool {
	return e1.Data.Equal(&e2.Data)
}

func (e Entry) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(e.Bytes())), nil
}

func (e *Entry) UnmarshalText(text []byte) error {
	return e.Data.UnmarshalText(text)
}

func (e *Entry) Clone() *Entry {
	data := NewDataFromBytes(e.Data.Bytes())
	return &Entry{Data: *data}
}

// CheckEntryInField reports whether every element of the Entry is inside the
// BN254 scalar field.  MerkleTree.AddEntry checks the field of its own curve.
func CheckEntryInField(e Entry) bool {
	return BN254.inFieldAll(ElemBytesToBigInts(e.Data[:]))
}
