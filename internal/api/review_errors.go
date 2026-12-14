package api

import (
	"errors"
	"net/http"

	"github.com/Jagtech-Services/go-tari-netmap/internal/storage"
)

func writeReviewError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, storage.ErrSubmissionChanged), errors.Is(err, storage.ErrAddressOptedIn),
		errors.Is(err, storage.ErrOwnerConflict), errors.Is(err, storage.ErrWalletTargetChanged):
		writeError(w, http.StatusConflict, err)
	case errors.Is(err, storage.ErrNotFound):
		writeError(w, http.StatusNotFound, err)
	default:
		writeError(w, http.StatusInternalServerError, err)
	}
}
