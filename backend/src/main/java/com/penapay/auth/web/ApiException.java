package com.penapay.auth.web;

import org.springframework.http.HttpStatus;

public class ApiException extends RuntimeException {
    private final HttpStatus status;
    private final String title;
    private final long retryAfterMillis;

    public ApiException(HttpStatus status, String title, String detail) {
        this(status, title, detail, 0);
    }

    public ApiException(HttpStatus status, String title, String detail, long retryAfterMillis) {
        super(detail);
        this.status = status;
        this.title = title;
        this.retryAfterMillis = retryAfterMillis;
    }

    public HttpStatus getStatus() { return status; }
    public String getTitle() { return title; }
    public long getRetryAfterMillis() { return retryAfterMillis; }

    public static ApiException unauthorized() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "Autenticação inválida", "Não foi possível validar a solicitação.");
    }

    public static ApiException rateLimited(long retryMillis) {
        return new ApiException(HttpStatus.TOO_MANY_REQUESTS, "Muitas tentativas", "Aguarde antes de tentar novamente.", retryMillis);
    }
}
