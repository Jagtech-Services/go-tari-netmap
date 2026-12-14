-- Bind future approvals to the exact host that was successfully probed.
-- Existing rows retain their original port and primary-address behavior.
-- No inferred endpoints and no rewrite of historical submission decisions.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS wallet_http_host text;
