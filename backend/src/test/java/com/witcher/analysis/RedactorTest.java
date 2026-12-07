package com.witcher.analysis;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class RedactorTest {

    private final Redactor r = new Redactor();

    @Test
    void redactsOtpAfterAndBeforeKeyword() {
        assertThat(r.redact("Your OTP is 482913, valid 5 min")).doesNotContain("482913").contains("[REDACTED-OTP]");
        assertThat(r.redact("773201 is your verification code")).doesNotContain("773201");
    }

    @Test
    void redactsLuhnValidCardButKeepsRandomNumbersMasked() {
        String out = r.redact("card 4111 1111 1111 1111 exp 12/29");
        assertThat(out).contains("[REDACTED-CARD]").doesNotContain("4111 1111");
    }

    @Test
    void redactsIdentityAndContactData() {
        String out = r.redact("Aadhaar 2345 6789 0123, PAN ABCDE1234F, call +91 9876543210, mail a.b@example.com, pay me@okbank");
        assertThat(out)
                .doesNotContain("2345 6789 0123")
                .doesNotContain("ABCDE1234F")
                .doesNotContain("9876543210")
                .doesNotContain("a.b@example.com")
                .doesNotContain("me@okbank");
    }

    @Test
    void redactsSecretsAndCvv() {
        String out = r.redact("password: hunter2 and CVV 123 and UPI PIN is 4321");
        assertThat(out).doesNotContain("hunter2").doesNotContain("123 ").doesNotContain("4321");
    }

    @Test
    void leavesOrdinaryTextAlone() {
        String text = "Lunch at 1 tomorrow? Bring 2 books.";
        assertThat(r.redact(text)).isEqualTo(text);
    }

    @Test
    void luhn() {
        assertThat(Redactor.luhnValid("4111111111111111")).isTrue();
        assertThat(Redactor.luhnValid("4111111111111112")).isFalse();
    }
}
