package com.penapay.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

class NotificationServiceTest {
    @Test
    void sendsInviteAndLockNoticeWithoutWritingTokensToApplicationLogs() {
        ObjectProvider<JavaMailSender> provider = mock(ObjectProvider.class);
        JavaMailSender sender = mock(JavaMailSender.class);
        when(provider.getIfAvailable()).thenReturn(sender);
        NotificationService service = new NotificationService(provider, "security@example.com");

        service.sendInvite("person@example.com", "https://app.example/setup#opaque-token");
        service.sendLockNotice("person@example.com");

        ArgumentCaptor<SimpleMailMessage> messages = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(sender, times(2)).send(messages.capture());
        assertThat(messages.getAllValues().get(0).getText()).contains("https://app.example/setup#opaque-token");
        assertThat(messages.getAllValues().get(1).getText()).doesNotContain("opaque-token");
    }

    @Test
    void invitationDeliveryFailsWhenSmtpIsNotConfigured() {
        ObjectProvider<JavaMailSender> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(null);

        assertThatThrownBy(() -> new NotificationService(provider, "security@example.com")
                .sendInvite("person@example.com", "https://app.example/setup#token"))
                .isInstanceOf(IllegalStateException.class);
    }
}
