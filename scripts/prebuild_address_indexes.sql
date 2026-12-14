-- Optional preparation on an existing installation before migration 0019.
-- Use psql -X -v ON_ERROR_STOP=1 -f scripts/prebuild_address_indexes.sql
-- with the service's database and search path. Do not wrap in a transaction.
-- This script leaves migration bookkeeping to the normal startup path.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_nodes_address_folded ON nodes (lower(address));
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_nodes_address_id ON nodes (address, id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_node_addresses_address_folded ON node_addresses (lower(address));
