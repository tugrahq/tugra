# Example backend

A small backend that signs users in against Tugra and verifies access tokens without calling it. The installation guide uses it in [step 8](../../docs/installation.md#8-verify-the-token-in-your-backend).

## License

This directory is Apache-2.0 (see the SPDX header of each file), although it sits inside an AGPL-3.0-or-later module. Copy it into your own project and use it under Apache-2.0. Your application does not become AGPL.

## What to copy

Copy `backend.go`. It is a package of its own and imports nothing from Tugra. It needs one dependency:

```bash
go get github.com/go-jose/go-jose/v4
```

`cmd/backend` is a small server around it, and `backend_test.go` and `fuzz_test.go` are tests. Copy them only if you want them. This directory has no `go.mod` of its own: it is built as part of the Tugra module.
