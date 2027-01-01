-- The reference on an error page finds its entries without reading the whole log.
-- To go back: DROP INDEX iam.audit_events_correlation;
CREATE INDEX audit_events_correlation ON iam.audit_events (correlation_id);
