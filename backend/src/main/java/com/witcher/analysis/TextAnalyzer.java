package com.witcher.analysis;

import com.witcher.analysis.Signal.Confidence;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic scam-language rules (India-focused first). Rules describe tactics, not people:
 * a match is a warning sign, never a fraud verdict on a named party.
 */
@Component
public class TextAnalyzer {

    static final String PROVENANCE = "local-rules/text@" + RiskEngine.ENGINE_VERSION;
    private static final Pattern NEGATION = Pattern.compile("(?i)\\b(do not|don't|dont|never|not to|no one will)\\b");

    private record Rule(String code, String category, String description, Pattern pattern, int weight,
                        Confidence confidence, boolean negatable) {}

    private static Rule rule(String code, String category, String description, String regex, int weight,
                             Confidence c, boolean negatable) {
        return new Rule(code, category, description,
                Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE), weight, c, negatable);
    }

    private static final List<Rule> RULES = List.of(
            rule("OTP_REQUEST", "credential-theft",
                    "Asks you to share an OTP, PIN or verification code. Genuine banks and services never ask for these.",
                    "\\b(share|send|tell|forward|give|provide|read out)\\b.{0,40}\\b(otp|one[ -]?time password|verification code|upi pin|mpin|atm pin|cvv)\\b"
                            + "|\\b(otp|verification code|upi pin|mpin)\\b.{0,30}\\b(share|send|tell|forward|provide)\\b",
                    40, Confidence.HIGH, true),
            rule("UPI_PIN_TO_RECEIVE", "payment-fraud",
                    "Says you must scan a QR code or enter a UPI PIN to RECEIVE money. A PIN is only ever needed to SEND money.",
                    "\\b(scan|enter|use)\\b.{0,25}\\b(qr|upi pin|pin)\\b.{0,50}\\b(receive|get|credit|refund|cashback|claim)\\b",
                    40, Confidence.HIGH, false),
            rule("DIGITAL_ARREST", "impersonation",
                    "Claims police/CBI/customs/court action, a classic 'digital arrest' intimidation scam. Officials do not arrest or collect money over video calls.",
                    "digital arrest|\\b(cbi|police|customs|narcotics|ncb|enforcement directorate|trai|cyber ?cell|crime branch|rbi)\\b.{0,60}\\b(arrest|warrant|fir|case|parcel|illegal|money laundering|suspend)",
                    35, Confidence.HIGH, false),
            rule("REMOTE_ACCESS", "device-takeover",
                    "Asks you to install a screen-sharing or remote-control app, which gives a stranger control of your phone.",
                    "\\b(anydesk|teamviewer|quick ?support|rustdesk|airdroid|screen ?shar(e|ing))\\b",
                    35, Confidence.HIGH, false),
            rule("ACCOUNT_THREAT", "pressure",
                    "Threatens that an account, card, SIM or connection will be blocked or suspended.",
                    "\\b(account|card|sim|kyc|wallet|number|connection|pan)\\b.{0,40}\\b(block(ed)?|suspend(ed)?|deactivat(e|ed)|frozen|freeze|clos(e|ed)|disconnect(ed)?)\\b",
                    20, Confidence.MEDIUM, false),
            rule("KYC_UPDATE", "credential-theft",
                    "Asks you to update KYC/PAN/Aadhaar via a message or link, a very common bank impersonation lure.",
                    "\\b(update|complete|verify|link|re-?kyc)\\b.{0,25}\\b(kyc|pan|aadhaar|aadhar)\\b",
                    20, Confidence.MEDIUM, false),
            rule("URGENCY", "pressure",
                    "Creates urgency or a deadline to stop you from checking.",
                    "\\b(urgent(ly)?|immediately|within \\d+ ?(hours?|hrs|minutes?|mins)|today only|last chance|act now|expires? (today|tonight)|final (notice|warning))\\b",
                    12, Confidence.MEDIUM, false),
            rule("UPFRONT_FEE", "payment-fraud",
                    "Asks for a registration, processing, security or joining fee before a job, loan or prize. Legitimate employers do not charge to hire.",
                    "\\b(registration|joining|processing|security|verification|onboarding|training|kit)\\b\\s+(fee|deposit|charge|amount)s?",
                    25, Confidence.MEDIUM, false),
            rule("TASK_JOB_SCAM", "job-scam",
                    "Offers easy pay for liking, rating or reviewing videos/hotels/products, the pattern of 'task' job scams.",
                    "\\b(like|subscribe|rate|review|follow)\\b.{0,30}\\b(videos?|hotels?|products?|pages?|channels?|movies?)\\b.{0,50}\\b(earn|paid|pay|commission|salary|income|₹|rs\\.?|inr)",
                    30, Confidence.HIGH, false),
            rule("EASY_MONEY_JOB", "job-scam",
                    "Promises high daily income for little work (work-from-home / part-time).",
                    "\\b(work from home|wfh|part[ -]?time|home based|online job)\\b.{0,60}\\b(earn|income|salary)\\b.{0,30}(₹|rs\\.?|inr|\\d)"
                            + "|\\bearn\\b.{0,15}(₹|rs\\.? ?|inr ?)\\d[\\d,]*.{0,20}\\b(per day|daily|per hour|a day)\\b",
                    20, Confidence.MEDIUM, false),
            rule("GUARANTEED_RETURNS", "investment-scam",
                    "Promises guaranteed or unrealistically high investment returns.",
                    "\\b(guaranteed|assured|fixed|risk[ -]?free)\\b.{0,25}\\b(returns?|profits?|income|gains?)\\b|\\b(double|triple)\\b.{0,15}\\b(your )?(money|investment)\\b|\\d{2,3}\\s?% (daily|weekly|monthly) (returns?|profit)",
                    30, Confidence.HIGH, false),
            rule("PRIZE_LURE", "lottery-scam",
                    "Claims you won a prize, lottery or reward you did not enter.",
                    "\\b(you (have )?won|winner|lottery|lucky draw|jackpot|kbc|congratulations)\\b.{0,60}\\b(claim|collect|prize|reward|₹|rs|cash)\\b",
                    20, Confidence.MEDIUM, false),
            rule("UNUSUAL_PAYMENT_METHOD", "payment-fraud",
                    "Asks for payment by gift card, crypto or similar untraceable methods.",
                    "\\b(gift ?cards?|google play (card|code)|amazon pay (card|voucher)|usdt|bitcoin|crypto(currency)?)\\b.{0,40}\\b(pay|send|buy|transfer|deposit)\\b"
                            + "|\\b(pay|send|buy|transfer|deposit)\\b.{0,40}\\b(gift ?cards?|usdt|bitcoin|crypto(currency)?)\\b",
                    25, Confidence.MEDIUM, false),
            rule("SECRECY", "pressure",
                    "Tells you to keep it secret from family, bank or police, a strong manipulation sign.",
                    "\\b(do not|don't|dont|never)\\b\\s+(tell|inform|share (this )?with|discuss with)\\b.{0,20}\\b(anyone|family|bank|police|parents|relatives)\\b",
                    25, Confidence.HIGH, false),
            rule("UTILITY_DISCONNECT", "impersonation",
                    "Threatens electricity/gas disconnection tonight unless you call a number or pay now.",
                    "\\b(electricity|power|bijli|gas)\\b.{0,50}\\b(disconnect(ed|ion)?|cut)\\b.{0,50}\\b(tonight|today|\\d+ ?(pm|am))\\b",
                    30, Confidence.HIGH, false),
            rule("PARCEL_LURE", "impersonation",
                    "Claims a parcel is held or undeliverable and asks you to pay or update details via link.",
                    "\\b(parcel|package|shipment|courier)\\b.{0,50}\\b(held|on hold|undeliver(able|ed)|failed|customs|redeliver(y)?|address (is )?incomplete)\\b",
                    15, Confidence.MEDIUM, false),
            rule("APK_INSTALL", "device-takeover",
                    "Asks you to install an app from a file (.apk) or outside the official store.",
                    "\\.apk\\b|\\binstall\\b.{0,30}\\b(this|the|our)?\\s*app\\b.{0,30}\\b(link|file|download)\\b",
                    30, Confidence.HIGH, false)
    );

    public List<Signal> analyze(String text, Redactor redactor) {
        List<Signal> out = new ArrayList<>();
        if (text == null || text.isBlank()) return out;
        String normalized = text.replaceAll("\\s+", " ");
        for (Rule r : RULES) {
            Matcher m = r.pattern().matcher(normalized);
            while (m.find()) {
                if (r.negatable() && isNegated(normalized, m)) {
                    continue;
                }
                String evidence = redactor.redact(m.group());
                if (evidence.length() > 120) evidence = evidence.substring(0, 120) + "…";
                out.add(new Signal(r.code(), r.category(), r.description(), evidence, r.weight(), r.confidence(), PROVENANCE));
                break;
            }
        }
        return out;
    }

    /** "Do not share this OTP" is advice, not a request. Look inside the match and just before it. */
    private static boolean isNegated(String text, Matcher m) {
        int from = Math.max(0, m.start() - 25);
        String window = text.substring(from, m.end()).toLowerCase(Locale.ROOT);
        return NEGATION.matcher(window).find();
    }
}
