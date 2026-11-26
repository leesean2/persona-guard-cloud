-- Request types for what is asked on a video call (see `RequestType`). A real meeting platform
-- can carry an AI-generated participant, so the report records the request, not the face:
--
--   REMOTE_CONTROL    allow remote control / install a remote-access tool
--   SCREEN_SHARE      share the screen (recorded; routine in live-coding interviews)
--   DURING_CALL       the other requests in the report were made on a video call
--   UNSCHEDULED_CALL  pushed into a call without notice or with urgency
--
-- ADD VALUE is allowed inside the migration transaction (PostgreSQL 12+) as long as the new
-- values are not used in the same transaction, which they are not.
ALTER TYPE request_type ADD VALUE IF NOT EXISTS 'REMOTE_CONTROL';
ALTER TYPE request_type ADD VALUE IF NOT EXISTS 'SCREEN_SHARE';
ALTER TYPE request_type ADD VALUE IF NOT EXISTS 'DURING_CALL';
ALTER TYPE request_type ADD VALUE IF NOT EXISTS 'UNSCHEDULED_CALL';
