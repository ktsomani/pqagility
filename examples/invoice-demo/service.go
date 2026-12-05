package invoice

import (
	"context"
	"database/sql"
	"io"
	"net/http"

	"github.com/ktsomani/pqagility/migrate"
)

const invoiceID = "invoice-001"
const invoiceContext = "example.org/pqagility/demo/tenant-a/invoice-001"

type records struct{ db *sql.DB }

func (s records) Read(ctx context.Context, id string) (migrate.Record, error) {
	record := migrate.Record{AssociatedData: []byte(invoiceContext)}
	err := s.db.QueryRowContext(ctx, "SELECT revision::text, format, ciphertext FROM invoices WHERE id = $1", id).
		Scan(&record.Revision, &record.Format, &record.Ciphertext)
	return record, err
}

func (s records) CompareAndSwap(ctx context.Context, id, revision string, format migrate.RecordFormat, ciphertext []byte) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
UPDATE invoices SET revision = revision + 1, format = $3, ciphertext = $4
WHERE id = $1 AND revision = $2::bigint`, id, revision, format, ciphertext)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

type invoiceService struct {
	store       records
	writeFormat migrate.RecordFormat
	seal        func(context.Context, []byte) ([]byte, error)
	open        func(context.Context, migrate.Record) ([]byte, error)
}

func (s invoiceService) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /invoice", s.put)
	mux.HandleFunc("GET /invoice", s.get)
	return mux
}

func (s invoiceService) put(w http.ResponseWriter, r *http.Request) {
	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		http.Error(w, "invalid invoice", http.StatusBadRequest)
		return
	}
	defer clear(payload)
	ciphertext, err := s.seal(r.Context(), payload)
	if err != nil {
		http.Error(w, "could not encrypt invoice", http.StatusInternalServerError)
		return
	}
	_, err = s.store.db.ExecContext(r.Context(), `
INSERT INTO invoices (id, revision, format, ciphertext) VALUES ($1, 1, $2, $3)
ON CONFLICT (id) DO UPDATE SET revision = invoices.revision + 1,
format = EXCLUDED.format, ciphertext = EXCLUDED.ciphertext`, invoiceID, s.writeFormat, ciphertext)
	if err != nil {
		http.Error(w, "could not save invoice", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s invoiceService) get(w http.ResponseWriter, r *http.Request) {
	record, err := s.store.Read(r.Context(), invoiceID)
	if err != nil {
		http.Error(w, "could not load invoice", http.StatusInternalServerError)
		return
	}
	plaintext, err := s.open(r.Context(), record)
	if err != nil {
		http.Error(w, "could not decrypt invoice", http.StatusInternalServerError)
		return
	}
	defer clear(plaintext)
	_, _ = w.Write(plaintext)
}
