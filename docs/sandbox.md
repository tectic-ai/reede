# Set up the sandbox

This guide prepares a Linux host so that Reede runs each task in its own gVisor container, and shows
how to check that the limits hold. This setup is the one Reede supports and tests in CI: Ubuntu
24.04 on x86_64, Docker, and gVisor's `runsc` as an extra Docker runtime.

Without a sandbox, the egress allowlist is only an answer your code has to respect. With it, the
task has no other way out.

## 1. Install Docker and gVisor

Install [Docker Engine](https://docs.docker.com/engine/install/ubuntu/), then gVisor. Pin the
release you tested instead of `latest` in production; the dates are in gVisor's
[install guide](https://gvisor.dev/docs/user_guide/install).

```sh
URL=https://storage.googleapis.com/gvisor/releases/release/latest/$(uname -m)
cd "$(mktemp -d)"
curl -fsSO $URL/gvisor.tar.bz2 -fsSO $URL/gvisor.tar.bz2.sha512
sha512sum -c gvisor.tar.bz2.sha512
sudo tar -xjf gvisor.tar.bz2 --no-same-owner -C /usr/local/bin
sudo runsc install             # adds the runtime `runsc` to /etc/docker/daemon.json
sudo systemctl restart docker  # restarts running containers unless live-restore is on
```

Other containers on the host keep using Docker's default runtime.

## 2. Get the image

Reede never pulls an image by itself, so pull the one your tasks use:

```sh
sudo docker pull alpine:3.20
```

## 3. Check the host

From a checkout of this repository:

```sh
cargo build --example sandbox
sudo target/debug/examples/sandbox
```

It starts a sandbox with the production settings and checks that the task runs on gVisor's kernel,
without root and on a read-only image, that it reaches an allowed host, and that it reaches no other
host, neither through the proxy nor around it. It exits with 1 if one of these does not hold. Run it
again after every update of Docker, gVisor or the firewall.

## 4. Use it

Set `REEDE_ISOLATION_BACKEND=gvisor` for your program and get the backend from
`reede::create_isolation_backend()`. Without that variable every operation is refused: Reede does
not fall back to running commands unprotected.

The process needs access to Docker, which amounts to root on the host, and the right to bind port 53
for the DNS filter. Run it as root, or give it the `docker` group and `CAP_NET_BIND_SERVICE`. Nothing
else on the host may listen on port 53 on all addresses.

| Variable | Meaning | Default |
|---|---|---|
| `REEDE_SANDBOX_IMAGE` | image of the tasks | `alpine:3.20` |
| `REEDE_EGRESS_MODE` | `proxy`, or `none` for no network at all | `proxy` |
| `REEDE_EGRESS_SUBNET_PREFIX` | first half of the address range for sandbox networks | `172.30` |
| `REEDE_EGRESS_PROXY_PORT` | port of the proxy | `13128` |
| `REEDE_EGRESS_DNS_UPSTREAM` | resolver for allowed names | `1.1.1.1:53` |
| `REEDE_EGRESS_DENY_CIDRS` | more address ranges to refuse, separated by commas | none |
| `REEDE_SANDBOX_MEMORY_BYTES`, `REEDE_SANDBOX_PIDS`, `REEDE_SANDBOX_CPUS` | limits of each sandbox | 256 MiB, 256, 1 |
| `REEDE_RUNSC_RUNTIME`, `DOCKER_BIN` | names of the runtime and the Docker client | `runsc`, `docker` |

A sandbox can reach its host at the gateway address of its network. Services on the host that listen
on all addresses are therefore open to the task, whatever the allowlist says. Bind them to
`127.0.0.1`, or let a firewall drop incoming connections from `172.30.0.0/16`, except for the two
ports below.

If a firewall blocks incoming connections, allow the sandboxes to reach their own gateway: TCP
`13128` and UDP `53` from `172.30.0.0/16` to `172.30.0.0/16`. Put the public addresses of the host
into `REEDE_EGRESS_DENY_CIDRS`. Private, loopback and metadata addresses are refused anyway.

## What it does not cover

- Other setups, such as Podman, Kubernetes or gVisor on other systems. They may work, but nothing
  tests them.
- The host itself. Keep its kernel, Docker and gVisor up to date.
- What a task sends to a host that you allowed.
