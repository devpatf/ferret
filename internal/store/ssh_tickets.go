package store

import (
	"context"

	"github.com/devpatf/ferret/internal/core"
)

// FindTicketByHash returns the ticket whose secret hashes to secretHash without consuming a use
// (the SSH layer checks target/login before redeeming). Expired or used-up tickets are returned
// as well; callers must check ValidUntil and UsesLeft.
func (s *Store) FindTicketByHash(ctx context.Context, secretHash string) (*core.Ticket, error) {
	return scanTicket(s.DB.QueryRowContext(ctx, `SELECT `+ticketCols+` FROM tickets WHERE secret_hash=?`, secretHash))
}
