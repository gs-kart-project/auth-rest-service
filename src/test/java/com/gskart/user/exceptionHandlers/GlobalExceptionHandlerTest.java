package com.gskart.user.exceptionHandlers;

import com.gskart.user.exceptions.JwtKeyStoreException;
import com.gskart.user.exceptions.RoleAlreadyExistsException;
import com.gskart.user.exceptions.RoleNotFoundException;
import com.gskart.user.exceptions.UserAlreadyRegisteredException;
import com.gskart.user.exceptions.UserException;
import com.gskart.user.exceptions.UserNotExistsException;
import com.gskart.user.exceptions.UserNotFoundException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;

import static org.assertj.core.api.Assertions.assertThat;

class GlobalExceptionHandlerTest {

    private final GlobalExceptionHandler handler = new GlobalExceptionHandler();

    @Test
    void handleAlreadyExists_returns409_forUserAlreadyRegistered() {
        ProblemDetail problemDetail = handler.handleAlreadyExists(new UserAlreadyRegisteredException("dup email"));

        assertThat(problemDetail.getStatus()).isEqualTo(HttpStatus.CONFLICT.value());
        assertThat(problemDetail.getDetail()).isEqualTo("dup email");
    }

    @Test
    void handleAlreadyExists_returns409_forRoleAlreadyExists() {
        ProblemDetail problemDetail = handler.handleAlreadyExists(new RoleAlreadyExistsException("dup role"));

        assertThat(problemDetail.getStatus()).isEqualTo(HttpStatus.CONFLICT.value());
    }

    @Test
    void handleNotFound_returns404_forUserNotFound() {
        ProblemDetail problemDetail = handler.handleNotFound(new UserNotFoundException("no such user"));

        assertThat(problemDetail.getStatus()).isEqualTo(HttpStatus.NOT_FOUND.value());
    }

    @Test
    void handleNotFound_returns404_forRoleNotFound() {
        ProblemDetail problemDetail = handler.handleNotFound(new RoleNotFoundException("no such role"));

        assertThat(problemDetail.getStatus()).isEqualTo(HttpStatus.NOT_FOUND.value());
    }

    @Test
    void handleUserException_returns400() {
        ProblemDetail problemDetail = handler.handleUserException(new UserException("bad request"));

        assertThat(problemDetail.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
        assertThat(problemDetail.getDetail()).isEqualTo("bad request");
    }

    @Test
    void handleAuthenticationFailure_returns401() {
        assertThat(handler.handleAuthenticationFailure(new UserNotExistsException("x")).getStatus())
                .isEqualTo(HttpStatus.UNAUTHORIZED.value());
    }

    @Test
    void handleJwtKeyStoreException_returns500_withGenericMessage() {
        ProblemDetail problemDetail = handler.handleJwtKeyStoreException(new JwtKeyStoreException("secret detail"));

        assertThat(problemDetail.getStatus()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR.value());
        assertThat(problemDetail.getDetail()).doesNotContain("secret detail");
    }

    @Test
    void handleUnexpectedException_returns500_withGenericMessage() {
        ProblemDetail problemDetail = handler.handleUnexpectedException(new RuntimeException("internal detail"));

        assertThat(problemDetail.getStatus()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR.value());
        assertThat(problemDetail.getDetail()).doesNotContain("internal detail");
    }
}
