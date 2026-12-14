-- Existing deployments can prebuild these indexes without blocking writers.
-- See scripts/prebuild_address_indexes.sql. All remain non-unique because
-- several keys may legitimately have the same address.
CREATE INDEX IF NOT EXISTS idx_nodes_address_folded ON nodes (lower(address));
CREATE INDEX IF NOT EXISTS idx_nodes_address_id ON nodes (address, id);
CREATE INDEX IF NOT EXISTS idx_node_addresses_address_folded ON node_addresses (lower(address));

-- An interrupted concurrent build can leave an invalid index with the
-- right name. IF NOT EXISTS alone would incorrectly record a successful
-- migration and leave the lookup on a full-table scan.
DO $$
BEGIN
    IF (SELECT count(*) FROM pg_index
        WHERE indisvalid AND indisready AND indpred IS NULL AND NOT indisunique AND (
            (indexrelid='idx_nodes_address_folded'::regclass AND indrelid='nodes'::regclass
             AND pg_get_indexdef(indexrelid, 1, true)='lower(address)') OR
            (indexrelid='idx_nodes_address_id'::regclass AND indrelid='nodes'::regclass
             AND pg_get_indexdef(indexrelid, 1, true)='address'
             AND pg_get_indexdef(indexrelid, 2, true)='id') OR
            (indexrelid='idx_node_addresses_address_folded'::regclass AND indrelid='node_addresses'::regclass
             AND pg_get_indexdef(indexrelid, 1, true)='lower(address)')
        )) <> 3 THEN
        RAISE EXCEPTION 'Missing, invalid or incompatible netmap address index. Inspect the prebuilt indexes before retrying.';
    END IF;
END $$;
