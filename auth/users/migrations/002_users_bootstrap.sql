-- Bootstrap-admin sign-away and removal of the users:write capability.
--
-- bootstrap marks the deployer account created (or promoted) from the
-- trustauth bootstrap admin spec. The flag is immutable: the account is the
-- OpenZeppelin-style deployer, locked as soon as another active root admin
-- exists and never re-activated.
--
-- users:write is no longer an API capability: user and role mutations are
-- authorized by the admin role tree (CanManage), so drop the stale scope from
-- existing databases while leaving every other root capability intact.

ALTER TABLE users ADD COLUMN IF NOT EXISTS bootstrap BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE roles
SET capabilities = array_remove(capabilities, 'users:write')
WHERE 'users:write' = ANY (capabilities);
