package ma.enset.securedocs;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.*;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation
    .ResponseEntityExceptionHandler;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;

// SEC-005 - Centralized secure error handling
@RestControllerAdvice
public class GlobalExceptionHandler
        extends ResponseEntityExceptionHandler {

    private static final Logger AUDIT =
        LoggerFactory.getLogger(GlobalExceptionHandler.class);

    record ApiError(int status, String message) {}

    @Override
    protected ResponseEntity<Object> handleExceptionInternal(
            Exception exception,
            Object body,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request) {

        if (status.is5xxServerError()) {
            AUDIT.error("Internal application error", exception);
        }

        var error = new ApiError(
            status.value(),
            safeMessage(status.value())
        );

        return super.handleExceptionInternal(
            exception, error, headers, status, request
        );
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Object> handleUnexpected(
            Exception exception,
            WebRequest request) throws Exception {

        // Let Spring Security handle authentication
        // and authorization errors
        if (exception instanceof AuthenticationException
                || exception instanceof AccessDeniedException) {
            throw exception;
        }

        if (exception instanceof ErrorResponse error) {
            return handleExceptionInternal(
                exception,
                null,
                error.getHeaders(),
                error.getStatusCode(),
                request
            );
        }

        return handleExceptionInternal(
            exception,
            null,
            new HttpHeaders(),
            HttpStatus.INTERNAL_SERVER_ERROR,
            request
        );
    }

    private String safeMessage(int status) {

        return switch (status) {
            case 400 -> "Requete invalide";
            case 401 -> "Authentification invalide ou requise";
            case 403 -> "Acces refuse";
            case 404 -> "Ressource introuvable";
            case 405 -> "Methode non autorisee";
            case 409 -> "Conflit";
            case 413 -> "Fichier trop volumineux";
            case 415 -> "Format non pris en charge";
            case 429 -> "Trop de tentatives";
            default -> status >= 500
                ? "Erreur interne du serveur"
                : "Demande refusee";
        };
    }
}