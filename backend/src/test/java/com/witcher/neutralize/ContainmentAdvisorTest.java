package com.witcher.neutralize;

import com.witcher.analysis.Redactor;
import com.witcher.analysis.RiskEngine;
import com.witcher.analysis.TextAnalyzer;
import com.witcher.analysis.ThreatIndicatorCache;
import com.witcher.analysis.UrlAnalyzer;
import com.witcher.neutralize.ContainmentAdvisor.ContainmentPlan;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ContainmentAdvisorTest {

    private final RiskEngine engine = new RiskEngine(
            new UrlAnalyzer(new ThreatIndicatorCache()), new TextAnalyzer(), new Redactor());
    private final ContainmentAdvisor advisor = new ContainmentAdvisor();

    private ContainmentPlan planFor(RiskEngine.InputType type, String content) {
        var a = engine.assess(type, content);
        return advisor.plan(a.verdict(), a.signals(), a.hosts());
    }

    private static List<String> ids(ContainmentPlan p) {
        return p.actions().stream().map(ContainmentAdvisor.Action::id).toList();
    }

    @Test
    void remoteAccessScamProposesCuttingOffAccess() {
        var p = planFor(RiskEngine.InputType.TEXT,
                "Bank support: install AnyDesk and share the 9 digit code so we can stop the fraud.");
        assertThat(ids(p)).contains("kill-remote-access", "preserve-and-report");
        assertThat(p.threatContainable()).isTrue();
    }

    @Test
    void maliciousUrlIsBlockedLocally() {
        var p = planFor(RiskEngine.InputType.URL, "http://login.phish.test/verify");
        assertThat(ids(p)).contains("block-host", "dont-open");
        assertThat(p.blockedHosts()).contains("login.phish.test");
    }

    @Test
    void upiPinToReceiveStopsPayment() {
        var p = planFor(RiskEngine.InputType.TEXT, "Scan this QR and enter UPI PIN to receive your refund");
        assertThat(ids(p)).contains("stop-payment");
    }

    @Test
    void benignInputNeedsNoContainment() {
        var p = planFor(RiskEngine.InputType.TEXT, "Are we meeting for lunch tomorrow at 1?");
        assertThat(p.threatContainable()).isFalse();
        assertThat(p.actions()).isEmpty();
        assertThat(p.blockedHosts()).isEmpty();
    }

    @Test
    void planNeverTargetsTheAttacker() {
        var p = planFor(RiskEngine.InputType.TEXT,
                "CBI officer: you are under digital arrest, share OTP and install AnyDesk now.");
        // Every action scope is the user's own property / self / authorities — never the sender.
        assertThat(p.actions()).allSatisfy(a ->
                assertThat(a.scope()).isIn("This device", "This device / your network", "Your accounts", "You", "Authorities"));
        assertThat(p.boundary()).contains("never attacks, traces or retaliates");
    }
}
