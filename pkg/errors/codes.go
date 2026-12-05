package errors

type ErrorCode string

const (
	ErrUnauthorized   ErrorCode = "UNAUTHORIZED"
	ErrInternalServer ErrorCode = "INTERNAL_SERVER_ERROR"
	ErrExternalAPI    ErrorCode = "EXTERNAL_API_ERROR"
)
