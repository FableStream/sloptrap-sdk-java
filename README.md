# SlopTrap Java SDK (`org.sloptrap:sloptrap-sdk-java`)

Zero-dependency Java 17+ SDK for verifying signed SlopTrap matched-account lists (`Ed25519` + `SHA-256`), resolving canonical 3-tier classifications (`clean`, `creative_ai`, `slop`) and 14 channel-type tags, and persisting user-controlled `allow` / `block` exceptions outside update-managed directories.

> **Capability boundary:** Evaluates signed matched-account lists in O(1) memory; does not execute `.strule` WebAssembly bundles (use `@sloptrap/sdk` or `sloptrap-sdk-go` when local WASM rule execution is needed).

## Usage

```java
import java.nio.file.Paths;
import org.sloptrap.SlopTrapPolicy;

var policy = new SlopTrapPolicy(Paths.get(System.getProperty("user.home"), ".config/myapp/sloptrap.properties"));
policy.loadVerifiedList("youtube", "slop-docu-essay-mill", generatedAtIso, itemSignatureB64, listBodyText);

var decision = policy.decide("@example");
// decision.action() -> "allow" | "block"
// decision.classification() -> "clean" | "creative_ai" | "slop"
// decision.tag() -> canonical 14-tag id (e.g. "slop-documentary", "creative-content")
```

## Attribution & License

See [LICENSE](LICENSE). If your application has a settings page or is a self-hosted site, display a visible link to `https://sloptrap.github.io/` (`SlopTrapPolicy.ATTRIBUTION_TEXT` / `SlopTrapPolicy.ATTRIBUTION_URL`) at the bottom of that settings page or site.
