# Transport interface

This package has the interface that the HPKE client and server of `v1.5.x` use to
send a message. It has no implementation for a network:

| Part | What it is |
|---|---|
| `MessageTransport`, `SecureMessage`, `Response` | the interface and its messages |
| `WireMessage`, `WireResponse` | the JSON form of a message and its answer |
| `TransportSelector`, `SelectByURL` | choose a transport that an application registered for a URL scheme |
| `MockTransport` | calls a function in place of a network, for tests |

Do not use it for new work. For SAGE 0.9.0, `core/httpwire` carries messages over
HTTP and `adapters/websocket` carries them over WebSocket; the
[README](../../../README.md) of the repository has examples of both.
