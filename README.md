# Encrypted HTTP Body Protocol (EHBP)

EHBP encrypts the HTTP message body and leaves the rest of the message unmodified. Proxies route on the request metadata without seeing the body.

Start with [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md). It reads the repository top to bottom: the protocol, the verified core and its proofs, the six ports and how they are checked. The same material is a static site built from the tree by `.github/workflows/pages.yml`, or locally with `python3 docs/site/build.py --serve`.

| Part | Where | Document |
| --- | --- | --- |
| the protocol | `ehbp/SPEC.md` | [ehbp/SPEC.md](ehbp/SPEC.md) |
| the verified core | `ehbp/`, `shared/kit/` | [docs/core.md](docs/core.md) |
| the ports: a Go reference (server and client) and JavaScript, Python, Rust, Swift and Kotlin clients | `ports/<lang>/` | [docs/ports.md](docs/ports.md), [docs/surface.md](docs/surface.md) |
| the Dafny output, gitignored and built in CI | `ports/<lang>/generated/` | [docs/generated.md](docs/generated.md) |
| one fixture set, run on every client | `conformance/` | [docs/conformance.md](docs/conformance.md) |

## Build

The translated core is not committed. After a checkout:

```sh
./build/generate.sh && ./build/generate-events.sh
```

Then each port builds with one command ([docs/generated.md](docs/generated.md) section 2). CI does the same (`.github/workflows/ci.yml`).

## Install

| Language | Install | Notes |
| --- | --- | --- |
| Go | `go get github.com/lsd-cat/tinfoil-sdk-core/ports/go` | packages `client`, `identity`, `protocol`; Go 1.26+ |
| JavaScript | `npm install ehbp` | [ports/js/README.md](ports/js/README.md) |
| Python | `pip install tinfoil-ehbp` | package `ehbp`; [ports/python/](ports/python/) |
| Rust | `cargo add tinfoil-ehbp` | [ports/rust/](ports/rust/) |
| Swift | add this repository as a package dependency, product `EHBP` | [ports/swift/](ports/swift/); the core is an xcframework built by `ports/swift/build-core.sh` ([docs/swift-ffi.md](docs/swift-ffi.md)) |
| Kotlin | `implementation("com.github.lsd-cat:tinfoil-sdk-core:v<version>")` via JitPack | [ports/kotlin/README.md](ports/kotlin/README.md) |

## Quickstart (Go)

```sh
cd ports/go
go run ./cmd/example/server -l :8080 -i server_identity.json -v   # writes server_identity.json on first run
go run ./cmd/example/client -s http://localhost:8080 -v
go run ./cmd/fetch -X POST -d 'hello' http://localhost:8080/secure   # curl-like: encrypts the request, decrypts the response
```

Server middleware and client transport:

```go
id, err := identity.FromFile("server_identity.json")
mux.HandleFunc(protocol.KeysPath, id.ConfigHandler)
mux.Handle("/secure", id.Middleware()(handler))

tr, err := client.New("http://localhost:8080", client.Discovered())
resp, err := (&http.Client{Transport: tr}).Post("http://localhost:8080/secure", "text/plain", body)
```

## Limitations

EHBP keeps a message body confidential from intermediaries and authenticates a response body as the server's answer. It does not protect the method, URL, headers or status, does not detect truncation at a chunk boundary or a request delivered twice, hides no message sizes, and has no forward secrecy. See [ehbp/SPEC.md, Section 7.5](ehbp/SPEC.md#75-limitations) before relying on it for more than that.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md).
