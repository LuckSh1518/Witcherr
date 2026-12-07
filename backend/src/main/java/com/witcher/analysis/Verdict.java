package com.witcher.analysis;

/** User-facing outcomes from the brief (section 6). There is deliberately no "safe" verdict. */
public enum Verdict {
    HIGH_RISK("High risk",
            "Strong warning signs. Pause: do not pay, share codes or install apps. Verify through an official channel you look up yourself."),
    SUSPICIOUS("Suspicious",
            "Several warning signs. Verify independently (official app, website or helpline) before acting."),
    UNCLEAR("Unclear",
            "Not enough evidence either way. Be cautious and verify if money, codes or personal data are involved."),
    NO_KNOWN_WARNING("No known warning found",
            "No rule matched. This is not a guarantee of safety: new scams may not match any rule yet.");

    private final String label;
    private final String guidance;

    Verdict(String label, String guidance) {
        this.label = label;
        this.guidance = guidance;
    }

    public String label() { return label; }
    public String guidance() { return guidance; }
}
