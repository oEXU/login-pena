package com.penapay.auth.service;

import jakarta.mail.internet.MimeMessage;
import java.nio.charset.StandardCharsets;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class NotificationService {
    private static final Logger logger = LoggerFactory.getLogger(NotificationService.class);
    private final ObjectProvider<JavaMailSender> mailSender;
    private final String from;

    public NotificationService(ObjectProvider<JavaMailSender> mailSender,
                               @Value("${auth.mail-from:no-reply@penapay.local}") String from) {
        this.mailSender = mailSender; this.from = from;
    }

    public void sendInvite(String destination, String link) {
        JavaMailSender sender = mailSender.getIfAvailable();
        if (sender == null) throw new IllegalStateException("SMTP is not configured; invite delivery failed.");
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from); message.setTo(destination); message.setSubject("Convite de acesso Pena Pay");
        message.setText("Use este link nas próximas 24 horas para configurar seu autenticador: " + link
                + "\nSe você não esperava este convite, ignore esta mensagem.");
        sender.send(message);
    }

    public void sendLockNotice(String destination) {
        JavaMailSender sender = mailSender.getIfAvailable();
        if (sender == null) {
            logger.warn("Account lock notification could not be sent because SMTP is not configured.");
            return;
        }
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from); message.setTo(destination); message.setSubject("Aviso de segurança Pena Pay");
        message.setText("Detectamos várias tentativas de autenticação inválidas. O acesso foi temporariamente limitado. "
                + "Se não foi você, entre em contato com o suporte.");
        sender.send(message);
    }
}
