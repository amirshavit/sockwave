# sockwave

Expose a TCP service through a relay, with end-to-end encryption. Single file, zero dependencies, pure `asyncio`.

Run a tiny relay on any public host, and sockwave lets you reach a service behind NAT or a firewall (SSH, a database, a web app) without opening inbound ports. The relay only forwards bytes. It never sees your traffic in the clear.

## Features

- **End-to-end encrypted**: TLS 1.3 with a pre-shared key derived from your secret. No certificates to manage.
- **Relay-blind**: the relay pairs connections and pipes ciphertext.
- **Self-healing**: automatic reconnect with exponential backoff, plus heartbeats to detect dead links.
- **Proper half-close**: clean EOF handling in both directions.
- **One file, standard library only**.

## Requirements

Python 3.13+ (for TLS-PSK support in `ssl`) and optionally [uv](https://docs.astral.sh/uv/), which runs sockwave without a manual install.

## Usage

```
uvx sockwave keygen
uvx sockwave relay HOST:PORT
uvx sockwave connect HOST:PORT through HOST:PORT key KEY
uvx sockwave listen  HOST:PORT through HOST:PORT key KEY
```

Example: reach SSH on a machine behind NAT.

```sh
# 0. Generate a shared key: KEY=$(uvx sockwave keygen)

# 1. On a public host: run the relay
uvx sockwave relay 0.0.0.0:9000

# 2. On the machine with the service: publish it
uvx sockwave connect 127.0.0.1:22 through relay.example.com:9000 key "$KEY"

# 3. On your laptop: listen locally
uvx sockwave listen 127.0.0.1:2222 through relay.example.com:9000 key "$KEY"

ssh -p 2222 localhost
```

Generate a key once and share it between the `connect` and `listen` sides:

```sh
uvx sockwave keygen
```

Keys must be random (at least 128 bits), so use `keygen` rather than choosing your own.

## How it works

1. `connect` registers with the relay under an ID derived from the key.
2. `listen` accepts local connections and asks the relay to open one to the matching connector.
3. The connector dials the target and both sides meet at the relay.
4. The two ends upgrade the link to TLS 1.3 using a key-derived PSK, then tunnel data through it.

## License

MIT. See [LICENSE](LICENSE).