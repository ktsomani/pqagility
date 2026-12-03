package agility

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
)

// PostgresCheckpoint persists policy checkpoints in the database supplied by
// the application. Apply the schema in deploy/postgres-checkpoint.sql first.
type PostgresCheckpoint struct {
	DB *sql.DB
}

const acceptCheckpoint = `
INSERT INTO pqagility_policy_checkpoint AS stored (policy_scope, generation, digest)
VALUES ($1, $2::numeric, $3)
ON CONFLICT (policy_scope) DO UPDATE
SET generation = EXCLUDED.generation, digest = EXCLUDED.digest
WHERE stored.generation < EXCLUDED.generation
   OR (stored.generation = EXCLUDED.generation AND stored.digest = EXCLUDED.digest)
`

func (p PostgresCheckpoint) Accept(ctx context.Context, scope string, generation uint64, digest [32]byte) error {
	if p.DB == nil || !validToken(scope) || generation == 0 {
		return errors.New("checkpoint requires a database, valid scope, and nonzero generation")
	}
	result, err := p.DB.ExecContext(ctx, acceptCheckpoint, scope, strconv.FormatUint(generation, 10), digest[:])
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	switch changed {
	case 0:
		return ErrPolicyRollback
	case 1:
		return nil
	default:
		return errors.New("unexpected checkpoint update count")
	}
}
