-- Transactional action ledger (proposed replacement for the Google Sheet "Ledger" tab).
-- Not deployed. Policy ledger.transactional must stay false until this table is live
-- and every side-effect path writes through the statements below.
--
-- Target: SQL Server on the existing EC2 database host, database JobManager.
-- Requires the agents to reach that host over a network path that they are allowed to use.

CREATE TABLE dbo.JobLedger (
    action_id    NVARCHAR(128) NOT NULL,
    run_id       NVARCHAR(128) NOT NULL,
    state        VARCHAR(24)   NOT NULL
        CONSTRAINT CK_JobLedger_state CHECK (state IN ('INTENDED', 'VERIFIED', 'FAILED', 'OUTCOME_UNKNOWN')),
    attempts     INT           NOT NULL CONSTRAINT DF_JobLedger_attempts DEFAULT (1),
    evidence     NVARCHAR(512) NULL,
    updated_utc  DATETIME2(0)  NOT NULL CONSTRAINT DF_JobLedger_updated DEFAULT (SYSUTCDATETIME()),
    CONSTRAINT PK_JobLedger PRIMARY KEY CLUSTERED (action_id),
    CONSTRAINT CK_JobLedger_evidence CHECK (
        state = 'INTENDED' OR (evidence IS NOT NULL AND LEN(evidence) > 0))
);
-- One row per action_id. The primary key is the duplicate guard: a second INSERT for the
-- same action_id fails with error 2627 (unique/primary key violation).

-- CLAIM an action (single statement, atomic). Returns 1 row when this run owns it.
-- If the INSERT fails with 2627, another run already claimed it: stop.
--   INSERT dbo.JobLedger (action_id, run_id, state) VALUES (@action_id, @run_id, 'INTENDED');

-- RETRY a failed action, at most two retries (attempts counts INTENDED claims).
--   UPDATE dbo.JobLedger
--      SET state = 'INTENDED', run_id = @run_id, attempts = attempts + 1, updated_utc = SYSUTCDATETIME()
--    WHERE action_id = @action_id AND state = 'FAILED' AND attempts <= 2;
--   -- @@ROWCOUNT must be 1, otherwise stop (retry limit reached or state changed).

-- VERIFY (only the owner, only with evidence). Compare-and-set on run_id and state.
--   UPDATE dbo.JobLedger
--      SET state = 'VERIFIED', evidence = @evidence, updated_utc = SYSUTCDATETIME()
--    WHERE action_id = @action_id AND run_id = @run_id AND state = 'INTENDED';
--   -- @@ROWCOUNT must be 1.

-- FAIL (owner only, with evidence).
--   UPDATE dbo.JobLedger
--      SET state = 'FAILED', evidence = @evidence, updated_utc = SYSUTCDATETIME()
--    WHERE action_id = @action_id AND run_id = @run_id AND state = 'INTENDED';

-- OUTCOME_UNKNOWN (owner only, with what was observed).
--   UPDATE dbo.JobLedger
--      SET state = 'OUTCOME_UNKNOWN', evidence = @evidence, updated_utc = SYSUTCDATETIME()
--    WHERE action_id = @action_id AND run_id = @run_id AND state = 'INTENDED';

-- RECONCILE an OUTCOME_UNKNOWN action after checking the portal or Gmail.
--   UPDATE dbo.JobLedger
--      SET state = @new_state, evidence = @evidence, updated_utc = SYSUTCDATETIME()
--    WHERE action_id = @action_id AND state = 'OUTCOME_UNKNOWN'
--      AND @new_state IN ('VERIFIED', 'FAILED');
