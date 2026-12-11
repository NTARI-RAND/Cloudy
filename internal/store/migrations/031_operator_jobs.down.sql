-- 031_operator_jobs.down.sql
-- Refuses to roll back while operator jobs exist: dropping operator_id would
-- leave jobs with no submitter.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM jobs WHERE operator_id IS NOT NULL) THEN
        RAISE EXCEPTION '031 down: operator jobs exist; remove them deliberately before rolling back';
    END IF;
END $$;

DROP INDEX IF EXISTS idx_jobs_operator_id;
ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_one_submitter;
ALTER TABLE jobs DROP COLUMN IF EXISTS operator_id;
