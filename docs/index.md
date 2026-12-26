# trust docs

The documentation site is built from `docs/` with [MkDocs Material](https://squidfunk.github.io/mkdocs-material/).

- **[Security model →](WIKI.md)** — identity vs. authority planes, authority model, verification pipeline, crypto-agility, revocation, on-chain anchor, admin dashboard.
- **[Architecture →](ARCHITECTURE.md)** — package ownership and dependency map (generated with go-hygiene).
- **[Decisions (ADR) →](adr/0001-ownership-boundary.md)** — ownership boundary; agent access control.
- **[Plans →](plans/INDEX.md)** — what is shipped and what is next.
- **[API reference →](api/auth-users.md)** — generated from Go doc comments by gomarkdoc (`make docs-api`): auth/users, auth/httpauth, authority, delegation, verification, signature, attestation, commitment, merkle.

## Build the site

```
pip install -r docs/requirements.txt
mkdocs serve      # http://127.0.0.1:8000
mkdocs build      # static site → site/
```

`make docs` / `make docs-serve` wrap these. `make docs-api` regenerates `docs/api/*.md` with [gomarkdoc](https://github.com/princjef/gomarkdoc).
