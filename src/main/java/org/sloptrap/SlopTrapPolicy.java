package org.sloptrap;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

/**
 * Cryptographically verified SlopTrap matched-list policy and persistent user exception store
 * for Java 17+ desktop, server, and Android/JVM applications.
 */
public final class SlopTrapPolicy {
    public static final String ATTRIBUTION_TEXT = "Powered by SlopTrap";
    public static final String ATTRIBUTION_URL = "https://sloptrap.github.io/";
    public static final String OFFICIAL_LIST_PUBLIC_KEY = "303607bb2fc5bdebbb50021d3480d59da127d5c40122785ff4b6e228be54b3e1";

    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");
    private static final Set<String> SITES = Set.of("youtube", "tiktok", "pinterest");
    private static final Map<String, String> TAG_CLASSIFICATIONS = Map.ofEntries(
        Map.entry("creative-content", "creative_ai"),
        Map.entry("creative-animation", "creative_ai"),
        Map.entry("ai-assisted-creator", "creative_ai"),
        Map.entry("slop-documentary", "slop"),
        Map.entry("slop-info-channel", "slop"),
        Map.entry("slop-news-chyron", "slop"),
        Map.entry("slop-hijacked-necro", "slop"),
        Map.entry("slop-clone-farm", "slop"),
        Map.entry("slop-clip-mill", "slop"),
        Map.entry("slop-image-mill", "slop"),
        Map.entry("slop-funnel-spam", "slop"),
        Map.entry("slop-deceptive-fake", "slop"),
        Map.entry("slop-general", "slop"),
        Map.entry("human-creator", "clean")
    );

    public record Entry(int count, String classification, String tag) {}
    public record Decision(String action, String classification, String tag, String source) {}

    private final Map<String, Entry> entries = new HashMap<>();
    private final Properties exceptions = new Properties();
    private final Path preferencesFile;

    public SlopTrapPolicy(Path preferencesFile) throws IOException {
        this.preferencesFile = preferencesFile;
        if (Files.exists(preferencesFile)) {
            try (Reader reader = Files.newBufferedReader(preferencesFile, StandardCharsets.UTF_8)) {
                exceptions.load(reader);
            }
        }
    }

    public static String normalizeAccount(String raw) {
        if (raw == null) return "";
        String value = raw.trim();
        if (value.isEmpty() || value.length() > 101 || value.contains("/")) return "";
        if (value.startsWith("UC") && value.length() >= 20) return value;
        String handle = (value.startsWith("@") ? value : "@" + value).toLowerCase(Locale.ROOT);
        return handle.length() <= 101 ? handle : "";
    }

    private static Map<String, Entry> parseEntries(String text) {
        if (text == null || text.getBytes(StandardCharsets.UTF_8).length > 8 * 1024 * 1024) {
            throw new IllegalArgumentException("list too large");
        }
        Map<String, Entry> parsed = new LinkedHashMap<>();
        for (String line : text.split("\\R")) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("!") || line.startsWith("#")) continue;
            String[] columns = line.split("\\s+");
            String key = normalizeAccount(columns[0]);
            if (key.isEmpty()) continue;
            int count = 1;
            if (columns.length > 1) {
                try {
                    count = Integer.parseInt(columns[1]);
                } catch (NumberFormatException ex) {
                    continue;
                }
                if (count < 1) continue;
            }
            String classification = columns.length > 2 && "creative_ai".equals(columns[2]) ? "creative_ai" : "slop";
            String fallbackTag = "creative_ai".equals(classification) ? "creative-content" : "slop-general";
            String candidateTag = columns.length > 3 ? columns[3] : "";
            String tag = classification.equals(TAG_CLASSIFICATIONS.get(candidateTag)) ? candidateTag : fallbackTag;
            Entry prev = parsed.get(key);
            if (prev == null || count > prev.count()) {
                parsed.put(key, new Entry(count, classification, tag));
            }
            if (parsed.size() >= 200_000) break;
        }
        return parsed;
    }

    /**
     * Verifies the Ed25519 `sloptrap-list-item-v2` signature and SHA-256 digest against the pinned
     * SlopTrap list signing key before merging any account entries.
     */
    public int loadVerifiedList(String site, String ruleId, String generatedAt, String signatureB64, String body) {
        return loadVerifiedList(site, ruleId, generatedAt, signatureB64, body, OFFICIAL_LIST_PUBLIC_KEY);
    }

    /** Verifies the Ed25519 list-item signature and SHA-256 digest against {@code publicKeyHex}. */
    public int loadVerifiedList(String site, String ruleId, String generatedAt, String signatureB64, String body, String publicKeyHex) {
        if (site == null || !SITES.contains(site) || ruleId == null || !ruleId.matches("[a-z0-9][a-z0-9_-]{1,63}")) {
            throw new SecurityException("invalid list site or ruleId");
        }
        if (publicKeyHex == null || !publicKeyHex.matches("[0-9a-f]{64}")) {
            throw new SecurityException("invalid Ed25519 public key hex");
        }
        Map<String, Entry> parsed = parseEntries(body);
        byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
        try {
            String sha256Hex = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bodyBytes));
            String path = "lists/" + site + "/" + ruleId + ".txt";
            String message = "sloptrap-list-item-v2\n" + site + "\t" + ruleId + "\t" + path + "\t" + parsed.size() + "\t" + sha256Hex + "\t" + generatedAt;
            byte[] rawPub = HexFormat.of().parseHex(publicKeyHex);
            byte[] spki = new byte[ED25519_SPKI_PREFIX.length + rawPub.length];
            System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
            System.arraycopy(rawPub, 0, spki, ED25519_SPKI_PREFIX.length, rawPub.length);
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            byte[] sig = Base64.getDecoder().decode(signatureB64);
            if (sig.length != 64) throw new SecurityException("Ed25519 signature must be 64 bytes");
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(message.getBytes(StandardCharsets.UTF_8));
            if (!verifier.verify(sig)) {
                throw new SecurityException("Ed25519 list signature or SHA-256 digest verification failed");
            }
        } catch (IllegalArgumentException | GeneralSecurityException ex) {
            throw new SecurityException("Ed25519 list verification failed", ex);
        }
        return mergeEntries(parsed);
    }

    /** Loads a pre-authenticated local list body (prefer {@link #loadVerifiedList} for network updates). */
    public int loadList(String text) {
        return mergeEntries(parseEntries(text));
    }

    private int mergeEntries(Map<String, Entry> parsed) {
        int added = 0;
        for (Map.Entry<String, Entry> e : parsed.entrySet()) {
            Entry old = entries.get(e.getKey());
            if (old == null || e.getValue().count() > old.count()) {
                entries.put(e.getKey(), e.getValue());
                added++;
            }
            if (entries.size() >= 200_000) break;
        }
        return added;
    }

    public Decision decide(String account) {
        String key = normalizeAccount(account);
        String override = exceptions.getProperty(key);
        if ("allow".equals(override)) return new Decision("allow", "clean", "human-creator", "local_exception");
        if ("block".equals(override)) return new Decision("block", "slop", "slop-general", "local_exception");
        Entry hit = entries.get(key);
        if (hit == null) return new Decision("allow", "clean", "human-creator", "none");
        return new Decision("creative_ai".equals(hit.classification()) ? "allow" : "block", hit.classification(), hit.tag(), "list");
    }

    /** Passing {@code inherit} removes an override. Store in a user-data directory outside app updates. */
    public void setException(String account, String choice) throws IOException {
        String key = normalizeAccount(account);
        if (key.isEmpty() || !("allow".equals(choice) || "block".equals(choice) || "inherit".equals(choice))) {
            throw new IllegalArgumentException("invalid exception");
        }
        if ("inherit".equals(choice)) exceptions.remove(key);
        else exceptions.setProperty(key, choice);
        Path parent = preferencesFile.toAbsolutePath().getParent();
        Files.createDirectories(parent);
        Path temp = Files.createTempFile(parent, ".sloptrap-", ".tmp");
        try {
            try (Writer writer = Files.newBufferedWriter(temp, StandardCharsets.UTF_8)) {
                exceptions.store(writer, "SlopTrap local exceptions");
            }
            try {
                Files.move(temp, preferencesFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
                Files.move(temp, preferencesFile, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}
