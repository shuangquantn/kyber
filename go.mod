module go.dedis.ch/kyber/v4

go 1.25.0

require (
	github.com/cloudflare/circl v1.6.3
	github.com/consensys/gnark-crypto v0.19.2
	github.com/ethereum/go-ethereum v0.0.0-00010101000000-e75934e8178c
	github.com/kilic/bls12-381 v0.1.0
	github.com/stretchr/testify v1.12.1
	go.dedis.ch/fixbuf v1.0.3
	golang.org/x/crypto v0.55.0
	golang.org/x/sys v0.47.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/0xPolygonHermez/zisk/ziskasm/lang/go v0.0.0-20261103142117-f557332704da // indirect
	github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime v0.0.0-20251001021608-1fe7b43fc4d6 // indirect
	github.com/bits-and-blooms/bitset v1.24.4 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.0.1 // indirect
	github.com/holiman/uint256 v1.3.2 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
)

replace github.com/ethereum/go-ethereum => ../go-ethereum
