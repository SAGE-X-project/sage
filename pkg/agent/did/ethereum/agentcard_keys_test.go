package ethereum

import (
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	goethereum "github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sage-x-project/sage/pkg/agent/did"
	"github.com/sage-x-project/sage/pkg/blockchain/ethereum/contracts/agentcardregistry"
)

var errNodeDown = errors.New("node is down")

// registryNode answers the view calls of one agent; getKey fails for the
// hashes in down.
type registryNode struct {
	bind.ContractBackend
	abi   *abi.ABI
	agent agentcardregistry.AgentCardStorageAgentMetadata
	keys  map[[32]byte]agentcardregistry.AgentCardStorageAgentKey
	down  map[[32]byte]bool
}

func (n *registryNode) CallContract(_ context.Context, msg goethereum.CallMsg, _ *big.Int) ([]byte, error) {
	method, err := n.abi.MethodById(msg.Data)
	if err != nil {
		return nil, err
	}
	if method.Name != "getKey" {
		return method.Outputs.Pack(n.agent)
	}
	args, err := method.Inputs.Unpack(msg.Data[4:])
	if err != nil {
		return nil, err
	}
	hash := args[0].([32]byte)
	if n.down[hash] {
		return nil, errNodeDown
	}
	return method.Outputs.Pack(n.keys[hash])
}

// The registry order selects the signing key. If a key that cannot be read were
// left out, a failure of the node would select another key. A key without a
// proof is read, but never selected.
func TestAgentCardClient_KeyThatCannotBeReadIsAnError(t *testing.T) {
	unproven, first, second, third, unknown := [32]byte{4}, [32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{5}
	key := func(kind did.KeyType, data []byte) agentcardregistry.AgentCardStorageAgentKey {
		return agentcardregistry.AgentCardStorageAgentKey{KeyType: uint8(kind), KeyData: data, Signature: []byte{7}, Verified: true, RegisteredAt: big.NewInt(1)}
	}
	withoutProof := key(did.KeyTypeECDSA, secpKey(t))
	withoutProof.Verified = false
	registry, err := agentcardregistry.AgentCardRegistryMetaData.GetAbi()
	require.NoError(t, err)
	firstKey := secpKey(t)
	want, err := did.UnmarshalPublicKey(firstKey, "secp256k1")
	require.NoError(t, err)
	const agentDID = "did:sage:ethereum:0x1111111111111111111111111111111111111111"

	for _, tt := range []struct {
		name string
		down map[[32]byte]bool
		hole bool // the agent lists a key of which the node has no data
	}{
		{"all keys can be read", nil, false},
		{"the first key", map[[32]byte]bool{first: true}, false},
		{"a key that is not selected", map[[32]byte]bool{third: true}, false},
		{"a key without data", nil, true},
	} {
		listed := [][32]byte{unproven, first, second, third}
		if tt.hole {
			listed = append([][32]byte{unknown}, listed...)
		}
		node := &registryNode{
			abi: registry,
			agent: agentcardregistry.AgentCardStorageAgentMetadata{
				Did: agentDID, KeyHashes: listed, Owner: common.Address{1},
				RegisteredAt: big.NewInt(1), UpdatedAt: big.NewInt(1), Active: true, ChainId: big.NewInt(1),
			},
			keys: map[[32]byte]agentcardregistry.AgentCardStorageAgentKey{
				unknown: {RegisteredAt: new(big.Int)}, unproven: withoutProof,
				first: key(did.KeyTypeECDSA, firstKey), second: key(did.KeyTypeECDSA, secpKey(t)), third: key(did.KeyTypeEd25519, edKey(t)),
			},
			down: tt.down,
		}
		contract, err := agentcardregistry.NewAgentCardRegistry(common.Address{2}, node)
		require.NoError(t, err)
		c := &AgentCardClient{contract: contract, config: &did.RegistryConfig{}}

		for name, get := range map[string]func() (*did.AgentMetadata, error){
			"by DID": func() (*did.AgentMetadata, error) { return c.GetAgentByDID(context.Background(), agentDID) },
			"by ID":  func() (*did.AgentMetadata, error) { return c.GetAgent(context.Background(), [32]byte{9}) },
		} {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				agent, err := get()
				if tt.down != nil || tt.hole {
					require.ErrorContains(t, err, "getKey")
					assert.Equal(t, tt.down != nil, errors.Is(err, errNodeDown))
					assert.Nil(t, agent)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, want, agent.PublicKey)
				require.Len(t, agent.Keys, len(listed))
				for i, k := range agent.Keys {
					entry := node.keys[listed[i]]
					assert.Equal(t, did.AgentKey{Type: did.KeyType(entry.KeyType), KeyData: entry.KeyData, Signature: entry.Signature,
						Verified: entry.Verified, CreatedAt: time.Unix(1, 0)}, k)
				}
			})
		}
	}
}
