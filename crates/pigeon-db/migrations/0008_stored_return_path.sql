-- Return paths for senders too long to encode.
--
-- An SRS address carries the original sender inside a local part, which RFC
-- 5321 caps at 64 octets. Mailing lists, SES and SendGrid all use senders that
-- do not fit. For those the return path holds a random token instead, and the
-- sender it stands for is kept here.
--
-- The token is unguessable, so holding one is what proves this host issued the
-- address, the same as a valid tag does for an encoded one.
CREATE TABLE stored_return_path (
    token      TEXT NOT NULL PRIMARY KEY,
    sender     TEXT NOT NULL,
    issued_at  INTEGER NOT NULL
) STRICT;

-- Retention deletes by age.
CREATE INDEX stored_return_path_by_age ON stored_return_path(issued_at);
