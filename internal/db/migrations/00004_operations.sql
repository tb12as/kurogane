-- +goose Up
ALTER TABLE alert_rules ADD COLUMN runbook TEXT NOT NULL DEFAULT '';
ALTER TABLE silences ADD COLUMN series_id TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN tags_managed INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE servers DROP COLUMN tags_managed;
ALTER TABLE silences DROP COLUMN series_id;
ALTER TABLE alert_rules DROP COLUMN runbook;
