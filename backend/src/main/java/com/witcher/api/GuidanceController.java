package com.witcher.api;

import io.swagger.v3.oas.annotations.Operation;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/** Static, offline-cacheable incident guidance. Public: no token needed in an emergency. */
@RestController
@RequestMapping("/api/v1/guidance")
public class GuidanceController {

    public record Step(int order, String title, String detail, String link) {}

    public record Checklist(String id, String title, String disclaimer, String reviewedOn, List<Step> steps,
                            List<String> officialSources) {}

    private static final Checklist INDIA_FINANCIAL_FRAUD = new Checklist(
            "in-financial-fraud",
            "Lost money or shared bank details? Act now (India)",
            "WITCHER cannot recover money and does not guarantee recovery. Reporting quickly improves the chance that banks can act. Always use official numbers you look up yourself.",
            "2026-12-07",
            List.of(
                    new Step(1, "Call your bank or payment app immediately",
                            "Use the number printed on your card or inside the official app (not one from a message). Ask them to block the card/UPI and flag the transaction.", null),
                    new Step(2, "Call 1930 (National Cyber Crime Helpline)",
                            "Call as soon as possible, ideally within hours. Keep the transaction reference (UTR) ready.", "tel:1930"),
                    new Step(3, "File a complaint on the National Cyber Crime Reporting Portal",
                            "Register the complaint and note the acknowledgement number.", "https://cybercrime.gov.in/"),
                    new Step(4, "Preserve evidence",
                            "Save screenshots, transaction IDs/UTR, phone numbers, UPI IDs, URLs and messages. Do not delete chats.", null),
                    new Step(5, "Secure your accounts from a trusted device",
                            "Change passwords and UPI PIN, turn on two-factor authentication, sign out of other sessions, and remove any remote-access app (AnyDesk, TeamViewer, etc.) you were asked to install.", null),
                    new Step(6, "Stop all contact with the scammer",
                            "Do not pay any 'recovery' or 'refund' fee: recovery offers are a common follow-up scam.", null)),
            List.of("https://cybercrime.gov.in/", "Helpline: 1930"));

    private static final Checklist ACCOUNT_TAKEOVER = new Checklist(
            "account-takeover",
            "Think an account was hacked?",
            "These are general steps. Follow the official recovery flow of the affected service.",
            "2026-12-07",
            List.of(
                    new Step(1, "Use a device you trust", "Do the following from a device you believe is not compromised.", null),
                    new Step(2, "Recover and change the password", "Use the service's official 'forgot password' flow. Use a unique password or a passkey.", null),
                    new Step(3, "Sign out other sessions and review recovery details",
                            "Remove unknown devices, recovery emails/phones and connected apps.", null),
                    new Step(4, "Turn on phishing-resistant sign-in", "Prefer passkeys or an authenticator app over SMS codes where available.", null),
                    new Step(5, "Warn contacts", "Tell contacts not to act on money requests sent from the account.", null),
                    new Step(6, "Report it", "If money or identity misuse is involved in India, report via 1930 and cybercrime.gov.in.", "https://cybercrime.gov.in/")),
            List.of("https://www.cisa.gov/resources-tools/resources/implementing-phishing-resistant-mfa"));

    @Operation(summary = "Incident checklists (public, cacheable offline)")
    @GetMapping("/emergency")
    public List<Checklist> emergency() {
        return List.of(INDIA_FINANCIAL_FRAUD, ACCOUNT_TAKEOVER);
    }
}
