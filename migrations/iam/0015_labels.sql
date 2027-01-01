-- People can rename their own passkeys on their profile. 0010 took this away while nothing used it.
-- To go back, first remove the rename from the service, or it answers "unavailable". Then:
--   REVOKE UPDATE (label) ON iam.credentials FROM iam_runtime;
GRANT UPDATE (label) ON iam.credentials TO iam_runtime;
