# Static email-threat research corpus

This directory is a research handoff. It does not contain detector test results. The parent session owns integration and detector tests.

`manifest.json` records source provenance, campaign date separately from publication and repository dates, supplier labels separately from report claims, SHA-256 verification, acquisition failures, and artifact roles. `samples/` contains at most three newly collected specimens, each no larger than 10 MiB. Specimens are stored as inert `.bin` files or password-protected repository ZIPs. An inert suffix prevents normal file association; it does not neutralize the content.

Only static inspection is authorized here: bounded byte reads, hashing, archive metadata, and in-memory extraction. Do not open specimens in Office, a browser, Windows Script Host, Node, PowerShell, or a debugger. Do not mount disk images, follow extracted URLs, resolve embedded hostnames, or upload user files. Supplier archives may contain executable original member names; never extract members under those names.

The collection script only contacts MalwareBazaar's official API, reads the existing local key through Python AST without importing that file, and never saves or logs the key. It uses Python's ZIP reader for ZipCrypto or an in-memory WinZip AES reader using the already-installed `Cryptodome` module. It never evaluates sample code. Only the verified requested member is persisted as `<sha256>.bin`; nested archives are inventoried, not extracted. The collector's hard bounds apply both to downloaded bytes and to the requested member. Over-limit nested content remains uninspected.

See [the coverage note](../../docs/MAIL_THREAT_COVERAGE.md) for the 2010–2026 research map and static-client limitations. Family attribution and a hash match do not establish end-to-end email detection, endpoint prevention, or broad campaign coverage.
