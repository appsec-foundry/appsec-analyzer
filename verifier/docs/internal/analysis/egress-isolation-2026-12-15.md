# Egress isolation: guards against out-of-scope contact, and whether to add a network namespace (2026-12-15)

Status: layer A (egress tripwire) and the probe URL rule implemented on `claude/ecstatic-hypatia-y877wh`, not
merged. Layer B (network namespace and egress proxy) tested as a prototype outside the package and **not
implemented**; it would be a new feature and needs an agreed requirement first (AGENTS.md).

## Layers before this change

1. The model has no tools of its own; it returns JSON steps that a narrow tool set carries out (VER-017, VER-023).
   The agent CLIs are confined by flags and, for `claude` and `codex-cli`, a per-call check of their events.
2. `ScopeGuard` authorises scheme, host, port and path of every request, each redirect hop and the window.
3. The guarded transport checks every resolved address at connection time (no rebinding, no metadata or
   non-public addresses outside `networks`).
4. The proof browser runs in a network namespace with loopback only.
5. SSRF, out-of-band and traversal probes are steered to the listener and the marker file.

## Gaps found

| Gap | Now |
| --- | --- |
| A new code path with its own HTTP client or socket bypasses 2 and 3 | **closed by A** (audit hook, architecture test) |
| A probe of another class (IDOR, XSS, traversal with `file://`) could carry a third-party or internal URL the target fetches | **closed** (probe URL rule, `agent/tools.py`) |
| Agent CLI subprocesses have unrestricted network; confinement rests on their flags | open; only B covers it |
| With a scope proxy, the address check sees the proxy, not the target | open; what a proxy forwards is beyond A |
| No egress rules in the container image | open |

## A: egress tripwire (implemented)

`scope/egress.py`: a PEP 578 audit hook, armed by `verify` and `preflight` once they would contact the target.
Name resolution only for names the scope or the model profile's API host names; connections only to addresses the
guarded transport checked (address and port), the scope's `networks`, the API client's proxy from the
environment, or a public address right after an allowed name. Loopback is no exception, so a local forward proxy
does not get around it. Integration check with real sockets: the guarded transport reaches a local target, a
foreign client is refused at the metadata address before connecting. Limits: in-process only, `socket` module only,
not tamper-proof (the model runs no code here), and a client that honours `HTTPS_PROXY` reaches anything that proxy
forwards.

## B: network namespace and egress proxy (prototype only)

Prototype (not in the repository): the Verifier's work runs in `unshare --user --net --map-root-user` with only
loopback; a relay inside forwards one loopback port to a Unix socket; outside, a small proxy allows CONNECT and
plain HTTP only to allowlisted host:port and refuses non-public resolved addresses.

Measured, as root and as an unprivileged user in a Linux container:

- direct TCP, UDP and DNS from inside: all fail (`Network is unreachable`, no resolver);
- through the proxy: the allowed target answers 200; the metadata address and another port get 403;
- set-up cost about 0.25 s per start.

So the mechanism works. What it would cost to adopt:

- **The callback listener** must move out of the namespace: the target cannot reach a listener on the namespace's
  loopback, so SSRF and out-of-band proofs would break. Hits would have to come back over a pipe.
- **The sign-in listener for the operator's browser** (`auth/interactive.py`) has the same problem.
- **`--browser-login`** opens a visible Chrome: it needs the display (X11 abstract sockets are per namespace) and
  network to the identity provider, which deliberately bypasses the guard (VER-069).
- **Login programs** are the operator's own and may contact anything; they would have to run outside.
- **Agent CLIs** need their provider hosts and login refresh through the proxy; the hosts differ per CLI and
  version and a missing one breaks the run.
- **Platforms**: Linux only. The container image cannot create namespaces with default restrictions (already
  documented for the proof browser), Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor by
  default, macOS has none. Everywhere else A remains the only layer.
- Path rules (`deny_paths`, `path_prefixes`) stay in the process unless the proxy terminates TLS.

## Recommendation

Do not adopt full B now: its extra protection over A is the agent CLI subprocesses and native code, while it moves
the callback and sign-in listeners, the login browser and login programs across a process boundary and adds a
Linux-only start path. If the agent CLIs' unrestricted network is to be closed, a narrower variant is worth a
requirement: run only the agent CLI subprocess in its own namespace, with a proxy that allows only its provider
hosts. That leaves the target path, listeners and sign-ins unchanged.
