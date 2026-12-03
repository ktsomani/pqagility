CREATE TABLE pqagility_policy_checkpoint (
    policy_scope text PRIMARY KEY CHECK (policy_scope ~ '^[a-z0-9_-]{1,64}$'),
    generation numeric(20, 0) NOT NULL CHECK (generation BETWEEN 1 AND 18446744073709551615),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32)
);
