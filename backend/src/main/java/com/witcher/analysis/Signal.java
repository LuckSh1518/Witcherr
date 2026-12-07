package com.witcher.analysis;

/**
 * One piece of evidence produced by a deterministic rule.
 * Evidence text is always redacted before it is placed here.
 */
public record Signal(
        String code,
        String category,
        String description,
        String evidence,
        int weight,
        Confidence confidence,
        String provenance) {

    public enum Confidence { LOW, MEDIUM, HIGH }
}
