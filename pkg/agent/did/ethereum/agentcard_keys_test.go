package ethereum

import (
	"context"
	"errors"
	"math/big"
	"testing"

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
// left out, a failure of the node would select another key.
func TestAgentCardClient_KeyThatCannotBeReadIsAnError(t *testing.T) {
	first, second, third := [32]byte{1}, [32]byte{2}, [32]byte{3}
	key := func(kind did.KeyType, data []byte) agentcardregistry.AgentCardStorageAgentKey {
		return agentcardregistry.AgentCardStorageAgentKey{KeyType: uint8(kind), KeyData: data, Verified: true, RegisteredAt: big.NewInt(1)}
	}
	registry, err := agentcardregistry.AgentCardRegistryMetaData.GetAbi()
	require.NoError(t, err)
	firstKey := secpKey(t)
	want, err := did.UnmarshalPublicKey(firstKey, "secp256k1")
	require.NoError(t, err)
	const agentDID = "did:sage:ethereum:0x1111111111111111111111111111111111111111"

	for _, tt := range []struct {
		name string
		down map[[32]byte]bool
	}{
		{"all keys can be read", nil},
		{"the first key", map[[32]byte]bool{first: true}},
		{"a key that is not selected", map[[32]byte]bool{third: true}},
	} {
		node := &registryNode{
			abi: registry,
			agent: agentcardregistry.AgentCardStorageAgentMetadata{
				Did: agentDID, KeyHashes: [][32]byte{first, second, third}, Owner: common.Address{1},
				RegisteredAt: big.NewInt(1), UpdatedAt: big.NewInt(1), Active: true, ChainId: big.NewInt(1),
			},
			keys: map[[32]byte]agentcardregistry.AgentCardStorageAgentKey{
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
				if tt.down != nil {
					require.ErrorIs(t, err, errNodeDown)
					assert.Nil(t, agent)
					return
				}
				require.NoError(t, err)
				assert.Len(t, agent.Keys, 3)
				assert.Equal(t, want, agent.PublicKey)
			})
		}
	}
}
