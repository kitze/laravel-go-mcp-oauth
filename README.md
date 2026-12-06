# laravel-go-mcp-oauth

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-mcp-oauth.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-mcp-oauth)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Streamable HTTP MCP server, /llms.txt, and hardened OAuth 2.1 PKCE authorization server (.well-known, DCR, refresh reuse revocation) for Laravel for Go.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-mcp-oauth
```

## Key Features

- Spec-compliant OAuth 2.1 authorization server with `/.well-known/*` discovery metadata and Dynamic Client Registration (`/oauth/register`).
- PKCE S256 `/oauth/authorize` and `/oauth/token` endpoints with refresh-token rotation and reuse revocation.
- JSON-RPC 2.0 Streamable HTTP `POST /api/mcp` server with typed tool and resource registration.
- Built-in `/llms.txt` route so Claude, Cursor, and autonomous agents can discover and connect immediately.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-mcp-oauth"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			mcpoauth.New(),
		},
	}
}

// Retrieve inside any handler or boot hook:
// srv := mcpoauth.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
