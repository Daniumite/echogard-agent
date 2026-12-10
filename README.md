# EchoGard agent

The program that runs on your servers when you use [EchoGard](https://echogard.com). This is its full source, so you can read exactly what it does before you install it, and build it yourself.

## What it does

- Reads CPU, memory, disk, network, processes, services and containers, and sends them to your EchoGard hub.
- Checks security: pending updates with known vulnerabilities, failed logins, open ports, and changes to critical files (Tripwires).
- Watches the files of the websites you add to Website Guard.
- Runs **only** the runbooks you install and approve, and in read-only mode by default.

## What it never does

- It never listens on a port: it only makes outbound HTTPS requests to one hub.
- It never runs a command sent over the network. Runbooks are local files you approve on the server itself.
- It never sends file contents, logs or passwords: only numbers, names and short alert texts (see `internal/payload`).
- It updates itself only to a release signed with the EchoGard release key (`internal/release/release.pub`). A hub, or anyone between you and it, cannot push a different binary.

## Layout

| Path | What |
|---|---|
| `cmd/monagent` | the agent program |
| `internal/agent/collect` | metrics: CPU, memory, disk, network, processes |
| `internal/agent/security`, `tripwire`, `audit` | security checks and file changes |
| `internal/agent/guard` | Website Guard |
| `internal/agent/runbook`, `actions` | runbooks you install and approve |
| `internal/agent/selfupdate` | signed updates |
| `internal/agent/send`, `buffer`, `state` | sending to the hub, offline buffer |
| `internal/payload` | everything the agent sends, field by field |
| `internal/release` | the release key and the signature check |
| `install` | the install scripts the hub serves |

## Build it

Go 1.26 or newer:

```sh
go build -trimpath -o monagent ./cmd/monagent
go test ./...
```

## Check a release

Every release is listed in a signed `release.json` on your hub (`https://YOUR-HUB/download/release.json`, signature in `release.json.sig`) with the SHA-256 of every binary, install script and SBOM. The EchoGard security page shows the one-line check: https://echogard.com/security/

## Report a security problem

Write to security@echogard.com. Please do not open a public issue for it.

## License

Apache License 2.0, see [LICENSE](LICENSE). Copyright 2026 EchoGard. "EchoGard" and its logo are trademarks and are not covered by the license.
