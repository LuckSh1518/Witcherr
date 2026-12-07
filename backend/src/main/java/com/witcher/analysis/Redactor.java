package com.witcher.analysis;

import org.springframework.stereotype.Component;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Removes OTPs, card numbers, identity numbers, contact details and credentials from text.
 * Applied to everything that is stored, logged or returned as evidence. Over-redaction is preferred
 * to leakage.
 */
@Component
public class Redactor {

    private static final Pattern CARD = Pattern.compile("(?<!\\d)(?:\\d[ -]?){12,18}\\d(?!\\d)");
    private static final Pattern AADHAAR = Pattern.compile("(?<!\\d)\\d{4}[ -]?\\d{4}[ -]?\\d{4}(?!\\d)");
    private static final Pattern PHONE = Pattern.compile("(?<![\\d+])(?:\\+91[ -]?|0)?[6-9]\\d{9}(?!\\d)");
    private static final Pattern LONG_NUMBER = Pattern.compile("(?<!\\d)\\d{9,18}(?!\\d)");
    private static final Pattern OTP_AFTER_KEYWORD = Pattern.compile(
            "(?i)((?:otp|one[ -]?time(?: password)?|verification code|security code|code|pin|passcode)\\D{0,25}?)(?<!\\d)(\\d{4,8})(?!\\d)");
    private static final Pattern OTP_BEFORE_KEYWORD = Pattern.compile(
            "(?i)(?<!\\d)\\d{4,8}(?!\\d)(\\s*(?:is|as)\\s+(?:your|the)\\s+(?:otp|one[ -]?time|verification|login|security))");
    private static final Pattern CVV = Pattern.compile("(?i)\\b(cvv|cvc)\\D{0,5}\\d{3,4}\\b");
    private static final Pattern PASSWORD = Pattern.compile("(?i)\\b(password|passwd|pwd|mpin|upi pin)(\\s*(?:is|:|=)\\s*)\\S+");
    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern UPI_ID = Pattern.compile("\\b[A-Za-z0-9._-]{2,}@[A-Za-z]{2,}\\b");
    private static final Pattern PAN = Pattern.compile("\\b[A-Z]{5}\\d{4}[A-Z]\\b");

    public String redact(String input) {
        if (input == null || input.isEmpty()) {
            return input;
        }
        String s = input;
        s = PASSWORD.matcher(s).replaceAll(m -> Matcher.quoteReplacement(m.group(1) + m.group(2) + "[REDACTED-SECRET]"));
        s = CVV.matcher(s).replaceAll(m -> Matcher.quoteReplacement(m.group(1) + " [REDACTED-CVV]"));
        s = CARD.matcher(s).replaceAll(m -> luhnValid(m.group()) ? "[REDACTED-CARD]" : Matcher.quoteReplacement(m.group()));
        s = AADHAAR.matcher(s).replaceAll("[REDACTED-ID]");
        s = PHONE.matcher(s).replaceAll("[REDACTED-PHONE]");
        s = LONG_NUMBER.matcher(s).replaceAll("[REDACTED-NUMBER]");
        s = OTP_AFTER_KEYWORD.matcher(s).replaceAll(m -> Matcher.quoteReplacement(m.group(1) + "[REDACTED-OTP]"));
        s = OTP_BEFORE_KEYWORD.matcher(s).replaceAll(m -> Matcher.quoteReplacement("[REDACTED-OTP]" + m.group(1)));
        s = EMAIL.matcher(s).replaceAll("[REDACTED-EMAIL]");
        s = UPI_ID.matcher(s).replaceAll("[REDACTED-UPI]");
        s = PAN.matcher(s).replaceAll("[REDACTED-PAN]");
        return s;
    }

    static boolean luhnValid(String raw) {
        String digits = raw.replaceAll("\\D", "");
        if (digits.length() < 13 || digits.length() > 19) {
            return false;
        }
        int sum = 0;
        boolean dbl = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (dbl) {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            dbl = !dbl;
        }
        return sum % 10 == 0;
    }
}
