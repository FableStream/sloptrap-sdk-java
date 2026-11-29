package org.sloptrap;

import java.nio.file.Files;

public class SlopTrapPolicyTest {
    private static final String OFFICIAL_EMPTY_BODY =
        "! SlopTrap Public Rule Matched Accounts (v2: account_key<TAB>count)\n" +
        "! Rule: creative-ai-storytelling\n" +
        "! Site: youtube\n" +
        "! Classification: creative_ai\n" +
        "! Tag: creative-content\n" +
        "! Entries: 0\n";
    private static final String OFFICIAL_SIG =
        "dHqTlJASXhxqqs7GdodysbjpgxLqRL545y4snJobkXvw7jl96/tBKbzrbxskYqtHpYoJVmBfQ/xliU7Mt6BmBA==";

    private static final String TEST_PUB_HEX = "adc14011f82d1c56d956aa4f9d73d8858361a606048525e0d08c638dc75dd8c7";
    private static final String TEST_BODY =
        "! SlopTrap Public Rule Matched Accounts (v2: account_key<TAB>count)\n" +
        "! Entries: 2\n" +
        "@spam\t5\tslop\tslop-funnel-spam\n" +
        "@story\t5\tcreative_ai\tcreative-content\n";
    private static final String TEST_SIG =
        "nbaC4bATTu7NmnaTjuDCZT7vaqRi49QwmOukfZ4TAK5Ie8qdPKcT8mP1FzHhrGehOPf7vY3gYww8YDEn3EhkDQ==";

    public static void main(String[] args) throws Exception {
        var path = Files.createTempDirectory("sloptrap-java-test").resolve("exceptions.properties");
        var policy = new SlopTrapPolicy(path);

        // Verify pinned official SlopTrap key signature
        int officialCount = policy.loadVerifiedList(
            "youtube", "creative-ai-storytelling", "2026-11-29T20:36:36Z", OFFICIAL_SIG, OFFICIAL_EMPTY_BODY
        );
        if (officialCount != 0) throw new AssertionError("official verified list");

        // Verify populated signed list
        int added = policy.loadVerifiedList(
            "youtube", "slop-docu-essay-mill", "2026-11-29T21:00:00Z", TEST_SIG, TEST_BODY, TEST_PUB_HEX
        );
        if (added != 2) throw new AssertionError("verified list count");
        if (!policy.decide("spam").action().equals("block")) throw new AssertionError("list block");
        if (!policy.decide("spam").tag().equals("slop-funnel-spam")) throw new AssertionError("canonical tag");
        if (!policy.decide("story").classification().equals("creative_ai")) throw new AssertionError("creative tag");

        // Reject tampered body
        boolean rejected = false;
        try {
            policy.loadVerifiedList(
                "youtube", "slop-docu-essay-mill", "2026-11-29T21:00:00Z", TEST_SIG, TEST_BODY + "@evil\t9\n", TEST_PUB_HEX
            );
        } catch (SecurityException expected) {
            rejected = true;
        }
        if (!rejected) throw new AssertionError("tampered body must fail Ed25519/SHA-256 check");

        // Unknown tag normalizes to canonical fallback
        policy.loadList("@unknown_tag\t5\tslop\tnot-a-real-tag\n");
        if (!policy.decide("@unknown_tag").tag().equals("slop-general")) throw new AssertionError("canonical fallback");

        policy.setException("spam", "allow");
        if (!new SlopTrapPolicy(path).decide("spam").action().equals("allow")) throw new AssertionError("exception persistence");
    }
}
