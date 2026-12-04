# sockwave

Expose a TCP service through a relay, with end-to-end encryption. Single file, zero dependencies.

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
uvx sockwave relay ADDR[:PORT]
uvx sockwave connect [ADDR:]PORT through ADDR[:PORT] key KEY
uvx sockwave listen  [ADDR:]PORT through ADDR[:PORT] key KEY
```

Example: reach SSH on a machine behind NAT.

```sh
# 0. Generate a shared key: KEY=$(uvx sockwave keygen)

# 1. On a public host: run the relay (default port is 2507)
uvx sockwave relay 0.0.0.0

# 2. On the machine with the service: publish it
uvx sockwave connect 22 through relay.example.com key "$KEY"

# 3. On your laptop: listen locally
uvx sockwave listen 2222 through relay.example.com key "$KEY"

ssh -p 2222 localhost
```

Generate a key once and share it between the `connect` and `listen` sides:

```sh
uvx sockwave keygen
```

Keys must be random (at least 128 bits), so use `keygen` rather than choosing your own.

## Free public relay

A free relay is running at 141.147.110.93, with no guarantees (no uptime, no support). 

```sh
vx sockwave connect 22 through 141.147.110.93 key "$KEY"
uvx sockwave listen 2222 through 141.147.110.93 key "$KEY"
```

## How it works

1. `connect` registers with the relay under an ID derived from the key.
2. `listen` accepts local connections and asks the relay to open one to the matching connector.
3. The connector dials the target and both sides meet at the relay.
4. The two ends upgrade the link to TLS 1.3 using a key-derived PSK, then tunnel data through it.

## License

MIT.