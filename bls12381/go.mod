module github.com/iden3/go-merkletree-sql/bls12381/v2

go 1.20

// Release prerequisite: go-iden3-crypto is pinned to the head of
// iden3/go-iden3-crypto#83, which carries the bls12381 package and is not
// yet tagged. go-merkletree-sql must likewise be bumped to the tag that
// carries Curve. Both become plain versions once those are released.
require (
	github.com/iden3/go-iden3-crypto/v2 v2.0.1-0.20261221100629-1904e43809ce
	github.com/iden3/go-merkletree-sql/v2 v2.0.4
	github.com/stretchr/testify v1.10.0
)

require (
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/dchest/blake512 v1.0.0 // indirect
	github.com/iden3/go-iden3-crypto v0.0.15 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	golang.org/x/sys v0.29.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)
