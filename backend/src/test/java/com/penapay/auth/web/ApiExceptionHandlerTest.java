package com.penapay.auth.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.mock.http.MockHttpInputMessage;
import org.springframework.mock.web.MockHttpServletRequest;

class ApiExceptionHandlerTest {
    private final ApiExceptionHandler handler = new ApiExceptionHandler();

    @Test
    void returnsProblemDetailAndRetryAfterForRateLimits() {
        MockHttpServletRequest request = request();

        var response = handler.apiException(ApiException.rateLimited(1501), request);

        assertThat(response.getStatusCode().value()).isEqualTo(429);
        assertThat(response.getHeaders().getContentType()).isEqualTo(MediaType.APPLICATION_PROBLEM_JSON);
        assertThat(response.getHeaders().getFirst(HttpHeaders.RETRY_AFTER)).isEqualTo("2");
        assertThat(response.getBody().getInstance().toString()).isEqualTo("/api/auth/verify-2fa");
        assertThat(response.getBody().getDetail()).doesNotContain("1501");
    }

    @Test
    void hidesInternalAndInvalidRequestDetails() {
        MockHttpServletRequest request = request();
        var invalid = handler.invalidRequest(new HttpMessageNotReadableException("secret", new MockHttpInputMessage(new byte[0])), request);
        var internal = handler.internalError(new IllegalStateException("database credential"), request);

        assertThat(invalid.getStatusCode().value()).isEqualTo(400);
        assertThat(invalid.getBody().getDetail()).doesNotContain("secret");
        assertThat(internal.getStatusCode().value()).isEqualTo(500);
        assertThat(internal.getBody().getDetail()).doesNotContain("database credential");
    }

    private MockHttpServletRequest request() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/api/auth/verify-2fa");
        return request;
    }
}
