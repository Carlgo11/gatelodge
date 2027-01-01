-- The offline operator may queue failed deliveries again. It still cannot change what they say.
GRANT SELECT ON iam.outbox TO iam_operator;
GRANT UPDATE (attempts, due_at, failed_at) ON iam.outbox TO iam_operator;
