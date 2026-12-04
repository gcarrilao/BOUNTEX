-- Endpoint operations: on /graphql, JSON-RPC, SOAP and parameter dispatchers
-- the path does not say what is called, the request does. An endpoint asset is
-- now one (url, method, operation): "" for an ordinary endpoint, else the
-- operation key of package apiop ("graphql:mutation AddFolder",
-- "jsonrpc:user.get", "soap:GetQuote", "param:action=delete").
ALTER TABLE assets ADD COLUMN IF NOT EXISTS operation TEXT NOT NULL DEFAULT '';
DROP INDEX IF EXISTS uq_av2_endpoint;
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_endpoint_op ON assets(url, method, operation) WHERE type = 'endpoint';
