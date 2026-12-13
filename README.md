# Componenta Auth Token

Purpose-separated, single-use bearer tokens for authentication flows.

`TokenCredential` uses the value factories from `componenta/random-token ^1.1`. Its public methods, wire format and redacted JSON representation stay the same.

The package is a reusable primitive for magic links, password reset and similar
one-time flows. It keeps one active token per subject, purpose and exact
binding. Magic links for separate browser transactions stay usable independently.
An unbound flow such as password reset keeps one active unbound token per
subject and purpose.

Consumption preserves the token's recorded timeline when the wall clock moves
backwards: `usedAt` cannot precede `createdAt`. Creation time is not a not-before
restriction. Expiry checks still use the current clock and retain the original
expiry; the token remains single-use.

A claim that completes at or after expiry is rejected even when it began before
expiry. The consumed token cannot be reused after that rejection.

`DatabaseTokenManager` consumption is irreversible once committed. If a later
clock failure prevents returning the record, the exception propagates and the
token remains consumed; an exception is not a guarantee of rollback.

A lookup also checks expiry after its database read completes. Lookup does not
consume the token or change its state.

## Identifier lookup

`TokenRequestProcessor` resolves token recipients through
`Componenta\Identity\IdentityByIdentifierProviderInterface` from Identity 1.3.
When upgrading to Auth Token 3, register the application's lookup under this
shared interface.

## Security properties

- credentials contain 32 CSPRNG bytes encoded as unpadded base64url;
- raw credentials are never persisted;
- persisted lookup values are SHA-256 hashes domain-separated by purpose and binding;
- replacement is atomic on the unique `(subject_uuid, purpose, binding_key)` key;
- consumption is atomic and single-use;
- purpose is part of lookup/consume, so a token issued for one flow cannot be
  accepted by another flow.

Issuance checks expiry after persistence. If the deadline elapsed or the
completion clock failed, it removes only the exact unpublished token. A
concurrent replacement remains current, and previously replaced tokens stay
invalid. Run `cleanup()` periodically to remove expired and consumed tokens.

## Upgrading the database

For new installations, use the matching script in `resources/schema/`. For an
existing installation, pause token workers, apply the migration for the
database, and deploy the new code before resuming the workers. The migration
preserves nullable bindings, credential hashes, expiration and consumption
timestamps. Existing unused tokens can be used until their original expiry.
The scripts target the bundled table definitions. For a customised table,
carry its names, indexes, constraints and triggers through your migration.

- [MySQL 8.4 migration](resources/migrations/2026-12-01-token-binding/mysql-8.4.sql)
- [PostgreSQL 12+ migration](resources/migrations/2026-12-01-token-binding/postgresql.sql)
- [SQLite 3.31+ migration](resources/migrations/2026-12-01-token-binding/sqlite.sql)
