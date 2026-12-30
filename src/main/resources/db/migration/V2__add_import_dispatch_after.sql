ALTER TABLE imports
    ADD COLUMN dispatch_after timestamptz NOT NULL DEFAULT now();

CREATE INDEX imports_pending_dispatch_idx
    ON imports (dispatch_after)
    WHERE status = 'PENDING';