package com.penapay.auth.web;

import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.penapay.auth.config.SecurityConfiguration;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.service.AuthService;
import com.penapay.auth.service.TokenService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = AuthController.class, properties = {
        "auth.origins=http://localhost:5173",
        "auth.csp-policy=default-src 'none'; frame-ancestors 'none'; base-uri 'self'",
        "auth.require-https=false"
})
@Import({SecurityConfiguration.class, ProblemWriter.class})
class AuthControllerValidationTest {
    @Autowired MockMvc mvc;
    @MockitoBean AuthService auth;
    @MockitoBean TokenService tokens;
    @MockitoBean UserRepository users;
    @MockitoBean JwtDecoder jwtDecoder;

    @Test
    void rejectsSqlInjectionAsAnInvalidEmailBeforeAuthenticationLookup() throws Exception {
        mvc.perform(post("/api/auth/identify").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"' OR '1'='1\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON));
        verifyNoInteractions(auth);
    }

    @Test
    void rejectsMarkupInEmailWithoutPassingItToAuthentication() throws Exception {
        mvc.perform(post("/api/auth/identify").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"<script>alert(1)</script>\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON));
        verifyNoInteractions(auth);
    }
}
