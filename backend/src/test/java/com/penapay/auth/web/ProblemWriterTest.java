package com.penapay.auth.web;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;

class ProblemWriterTest {
    @Test
    void writesStandardProblemJsonWithoutAcceptingExternalInstanceUris() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        new ProblemWriter(new ObjectMapper()).write(response, 401, "Unauthorized", "Sign in required", "https://attacker.example");

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getContentType()).isEqualTo("application/problem+json");
        var body = new ObjectMapper().readTree(response.getContentAsByteArray());
        assertThat(body.path("status").asInt()).isEqualTo(401);
        assertThat(body.path("title").asText()).isEqualTo("Unauthorized");
        assertThat(body.path("instance").isNull()).isTrue();
    }
}
