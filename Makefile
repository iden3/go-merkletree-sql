# Unit test
test:
	go test -v -race -timeout=60s -count=1 ./...

# Check that a BN254-only build does not link the BLS12-381 constant table.
check-curve-opt-in:
	@! go list -deps ./... 2>/dev/null | grep -i bls12381 \
		|| (echo "BLS12-381 leaked into the BN254 packages" && exit 1)
	@echo "ok: no BLS12-381 package in the BN254 import graph"

# Linter
lint:
	 golangci-lint --config .golangci.yml run

# Fix linter
fix-lint:
	golangci-lint --config .golangci.yml run --fix
