package com.witcher.neutralize;

import com.witcher.analysis.Signal;
import com.witcher.analysis.Verdict;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Turns detected signals into a <b>containment plan</b>: concrete, defensive actions that neutralise
 * the threat on the host WITCHER protects — this device, its accounts and its network.
 *
 * <p>Hard boundary: every action targets the user's own property, with consent and (for anything
 * consequential) explicit confirmation. WITCHER never acts against the attacker's systems, traces
 * them, or "hacks back" — that is unlawful and usually strikes an innocent hijacked device.
 */
@Component
public class ContainmentAdvisor {

    /** Who performs the action and how reversible / consequential it is. */
    public enum Mode {
        /** WITCHER does it automatically on this device (e.g. adds a local block). Reversible. */
        AUTOMATIC_LOCAL,
        /** WITCHER can do it, but asks the user to confirm first (consequential). */
        NEEDS_CONFIRMATION,
        /** WITCHER cannot do it directly on this platform; it guides the user step by step. */
        GUIDANCE
    }

    public record Action(String id, String title, String detail, Mode mode, String scope) {}

    public record ContainmentPlan(
            String headline,
            boolean threatContainable,
            List<String> blockedHosts,
            List<Action> actions,
            String boundary) {}

    private static final String BOUNDARY =
            "WITCHER neutralises threats only on your own device, accounts and network. "
                    + "It never attacks, traces or retaliates against the sender — that is illegal and often harms an innocent hacked device.";

    private static final Set<String> HOST_SIGNALS = Set.of(
            "KNOWN_BAD_HOST", "BRAND_LOOKALIKE", "PUNYCODE_HOST", "NON_ASCII_HOST",
            "IP_ADDRESS_HOST", "USERINFO_TRICK", "RISKY_TLD", "NO_TLS", "URL_SHORTENER",
            "CREDENTIAL_PATH", "DEEP_SUBDOMAIN", "MANY_HYPHENS", "MALFORMED_URL", "VERY_LONG_URL");

    public ContainmentPlan plan(Verdict verdict, List<Signal> signals, List<String> hosts) {
        Set<String> codes = new java.util.HashSet<>(signals.stream().map(Signal::code).toList());
        // Preserve order and de-duplicate by action id.
        Map<String, Action> actions = new LinkedHashMap<>();

        boolean hostThreat = codes.stream().anyMatch(HOST_SIGNALS::contains) && !hosts.isEmpty();
        if (hostThreat) {
            add(actions, new Action("block-host",
                    "Block " + (hosts.size() == 1 ? "this domain" : "these domains") + " on this device",
                    "WITCHER adds " + String.join(", ", hosts) + " to this device's local block list so the app, "
                            + "browser extension or router filter refuses it. Reversible any time.",
                    Mode.AUTOMATIC_LOCAL, "This device / your network"));
            add(actions, new Action("dont-open",
                    "Do not open the link",
                    "Do not tap it, and do not enter any details if it is already open. Close the tab.",
                    Mode.GUIDANCE, "This device"));
        }

        if (codes.contains("REMOTE_ACCESS")) {
            add(actions, new Action("kill-remote-access",
                    "Cut off remote access now",
                    "Turn on airplane mode, then uninstall any screen-sharing / remote-control app you were asked to add "
                            + "(AnyDesk, TeamViewer, QuickSupport, RustDesk, AirDroid). This removes the attacker's live foothold.",
                    Mode.NEEDS_CONFIRMATION, "This device"));
        }
        if (codes.contains("APK_INSTALL")) {
            add(actions, new Action("remove-sideloaded-app",
                    "Remove the app you were told to install",
                    "Uninstall the app/APK from this link, revoke its permissions, and run a Play Protect / store scan. "
                            + "Never install apps from links.",
                    Mode.NEEDS_CONFIRMATION, "This device"));
        }
        if (codes.contains("OTP_REQUEST") || codes.contains("KYC_UPDATE") || codes.contains("CREDENTIAL_PATH")) {
            add(actions, new Action("protect-credentials",
                    "Lock down what was targeted",
                    "Never share the OTP/PIN. If you already entered credentials, change the password and UPI/ATM PIN from a "
                            + "trusted device, turn on two-factor sign-in, and sign out all other sessions.",
                    Mode.GUIDANCE, "Your accounts"));
        }
        if (codes.contains("UPI_PIN_TO_RECEIVE") || codes.contains("UNUSUAL_PAYMENT_METHOD")
                || codes.contains("UPFRONT_FEE") || codes.contains("GUARANTEED_RETURNS") || codes.contains("PRIZE_LURE")) {
            add(actions, new Action("stop-payment",
                    "Do not pay — and block the payee",
                    "A PIN is never needed to receive money. Do not pay any fee, gift card or crypto. Block the UPI ID / number "
                            + "in your payment app. If money already left, use the emergency checklist immediately.",
                    Mode.GUIDANCE, "Your accounts"));
        }
        if (codes.contains("DIGITAL_ARREST") || codes.contains("SECRECY") || codes.contains("ACCOUNT_THREAT")
                || codes.contains("URGENCY") || codes.contains("UTILITY_DISCONNECT") || codes.contains("PARCEL_LURE")) {
            add(actions, new Action("break-contact",
                    "End contact and verify independently",
                    "Hang up / stop replying. Real officials, banks and utilities do not arrest over calls or demand instant "
                            + "payment. Verify only through a number you look up yourself.",
                    Mode.GUIDANCE, "You"));
        }

        if (verdict == Verdict.HIGH_RISK) {
            add(actions, new Action("preserve-and-report",
                    "Preserve evidence and report",
                    "Keep screenshots, numbers and references. In India, call 1930 and file at cybercrime.gov.in. "
                            + "See the emergency checklist for the full steps.",
                    Mode.GUIDANCE, "Authorities"));
        }

        String headline = switch (verdict) {
            case HIGH_RISK -> "Threat contained on this device. Complete the steps below to fully neutralise it.";
            case SUSPICIOUS -> "Precautionary containment applied. Verify before you act.";
            case UNCLEAR -> "No containment needed yet — stay cautious.";
            case NO_KNOWN_WARNING -> "Nothing to neutralise. This is not a guarantee of safety.";
        };

        return new ContainmentPlan(headline, hostThreat || !actions.isEmpty(),
                hostThreat ? List.copyOf(hosts) : List.of(), new ArrayList<>(actions.values()), BOUNDARY);
    }

    private static void add(Map<String, Action> map, Action a) {
        map.putIfAbsent(a.id(), a);
    }
}
