package io.github.comtel2000.javardpclient.protocol.ra;

import io.github.comtel2000.javardpclient.api.TrustVerifier;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parser and trust verifier for Windows Desktop Sharing / MS-RDPEIA {@code
 * IRDPSRAPIInvitation.ConnectionString} XML payloads.
 */
public final class RaInvitation {

  public record Endpoint(String host, int port) {}

  private static final Pattern TAG_A_PATTERN =
      Pattern.compile("<A\\s+([^>]*?)/?>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
  private static final Pattern TAG_L_PATTERN =
      Pattern.compile("<L\\s+([^>]*?)/?>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
  private static final Pattern ATTR_PATTERN =
      Pattern.compile("([A-Za-z0-9_:-]+)\\s*=\\s*\"([^\"]*)\"");
  private static final Pattern NUMERIC_ENTITY_PATTERN =
      Pattern.compile("&#(x[0-9A-Fa-f]+|[0-9]+);");

  private final String kh;
  private final String kh2;
  private final byte[] certificateDer;
  private final String authId;
  private final List<Endpoint> endpoints;
  private final String rawXml;

  private RaInvitation(
      String kh,
      String kh2,
      byte[] certificateDer,
      String authId,
      List<Endpoint> endpoints,
      String rawXml) {
    this.kh = kh;
    this.kh2 = kh2;
    this.certificateDer = certificateDer != null ? certificateDer.clone() : null;
    this.authId = authId != null ? authId : "";
    this.endpoints = List.copyOf(endpoints);
    this.rawXml = rawXml;
  }

  /**
   * Parses a Windows Desktop Sharing invitation XML string: {@code <E><A KH="..." KH2="..."
   * CE="..." ID="..."/><C><T ...><L P="..." N="..."/></T></C></E>}.
   */
  public static RaInvitation parse(String xml) {
    if (xml == null || xml.isBlank()) {
      throw new IllegalArgumentException("Invitation XML must not be blank");
    }
    String trimmed = stripBomAndOuterQuotes(xml.trim());
    Matcher aMatcher = TAG_A_PATTERN.matcher(trimmed);
    if (!aMatcher.find()) {
      throw new IllegalArgumentException("Invitation XML missing <A .../> element");
    }
    Map<String, String> authAttrs = parseAttributes(aMatcher.group(1));
    String kh = nonEmptyOrNull(authAttrs.get("KH"));
    String kh2 = nonEmptyOrNull(authAttrs.get("KH2"));
    String ceText = nonEmptyOrNull(authAttrs.get("CE"));
    String authId = authAttrs.getOrDefault("ID", "");

    byte[] certDer = null;
    if (ceText != null) {
      String normalizedB64 = ceText.replaceAll("\\s+", "");
      try {
        certDer = Base64.getDecoder().decode(normalizedB64);
      } catch (IllegalArgumentException e) {
        throw new IllegalArgumentException("Invalid Base64 certificate in CE attribute", e);
      }
    }

    List<Endpoint> endpoints = new ArrayList<>();
    Matcher lMatcher = TAG_L_PATTERN.matcher(trimmed);
    while (lMatcher.find()) {
      Map<String, String> lAttrs = parseAttributes(lMatcher.group(1));
      String pStr = nonEmptyOrNull(lAttrs.get("P"));
      String host = nonEmptyOrNull(lAttrs.get("N"));
      if (host == null) {
        host = nonEmptyOrNull(lAttrs.get("U"));
      }
      if (pStr != null && host != null) {
        try {
          int port = Integer.parseInt(pStr);
          if (port >= 1 && port <= 65535) {
            endpoints.add(new Endpoint(host, port));
          }
        } catch (NumberFormatException ignored) {
          // Skip malformed port entries
        }
      }
    }

    if (endpoints.isEmpty()) {
      throw new IllegalArgumentException(
          "Invitation XML contains no valid <L P=\"...\" N=\"...\"/> endpoints");
    }

    return new RaInvitation(kh, kh2, certDer, authId, endpoints, trimmed);
  }

  public String kh() {
    return kh;
  }

  public String kh2() {
    return kh2;
  }

  public byte[] certificateDer() {
    return certificateDer != null ? certificateDer.clone() : null;
  }

  public String authId() {
    return authId;
  }

  public List<Endpoint> endpoints() {
    return endpoints;
  }

  public String rawXml() {
    return rawXml;
  }

  /** Returns candidate endpoints ordered from most likely routable IPv4 to link-local/IPv6. */
  public List<Endpoint> rankedEndpoints() {
    List<Endpoint> copy = new ArrayList<>(endpoints);
    copy.sort(Comparator.comparingInt(RaInvitation::endpointRank));
    return List.copyOf(copy);
  }

  /** Returns the best candidate endpoint (preferring non-link-local IPv4 addresses). */
  public Endpoint bestEndpoint() {
    return rankedEndpoints().get(0);
  }

  /**
   * Returns a {@link TrustVerifier} pinning the invitation's embedded certificate ({@code CE}) or
   * falling back to {@code KH2}/{@code KH} hash verification when {@code CE} is omitted.
   */
  public TrustVerifier trustVerifier() {
    if (certificateDer == null && kh2 == null && kh == null) {
      return TrustVerifier.trustAll();
    }
    return new TrustVerifier() {
      @Override
      public boolean verify(String host, int port, X509Certificate[] chain) {
        return verifyChain(chain);
      }

      @Override
      public boolean enforceHostname() {
        // Mirror tickets pin the guest session cert/hash even across NAT or tunnel host overrides.
        return false;
      }
    };
  }

  boolean verifyChain(X509Certificate[] chain) {
    if (chain == null || chain.length == 0) {
      return false;
    }
    try {
      byte[] peerDer = chain[0].getEncoded();
      if (certificateDer != null && certificateDer.length > 0) {
        return MessageDigest.isEqual(peerDer, certificateDer);
      }
      byte[] spkiDer = chain[0].getPublicKey().getEncoded();
      if (kh2 != null && kh2.toLowerCase(Locale.ROOT).startsWith("sha256:")) {
        byte[] expected = Base64.getDecoder().decode(kh2.substring("sha256:".length()).trim());
        byte[] derHash = shaDigest("SHA-256", peerDer);
        byte[] spkiHash = shaDigest("SHA-256", spkiDer);
        return MessageDigest.isEqual(derHash, expected)
            || MessageDigest.isEqual(spkiHash, expected);
      }
      if (kh != null) {
        byte[] expected = Base64.getDecoder().decode(kh.trim());
        byte[] derHash = shaDigest("SHA-1", peerDer);
        byte[] spkiHash = shaDigest("SHA-1", spkiDer);
        return MessageDigest.isEqual(derHash, expected)
            || MessageDigest.isEqual(spkiHash, expected);
      }
      return true;
    } catch (CertificateEncodingException | IllegalArgumentException | NoSuchAlgorithmException e) {
      return false;
    }
  }

  private static byte[] shaDigest(String alg, byte[] data) throws NoSuchAlgorithmException {
    return MessageDigest.getInstance(alg).digest(data);
  }

  private static int endpointRank(Endpoint e) {
    String h = e.host().toLowerCase(Locale.ROOT);
    boolean isIpv6 = h.contains(":");
    if (!isIpv6) {
      if (h.startsWith("127.")) {
        return 0;
      }
      if (h.startsWith("192.168.") || h.startsWith("10.")) {
        return 1;
      }
      if (h.startsWith("169.254.")) {
        return 3; // APIPA link-local
      }
      return 2; // other IPv4 (e.g. 172.x / public)
    }
    if (h.startsWith("fe80:") || h.contains("%")) {
      return 5; // link-local IPv6
    }
    return 4; // global/ULA IPv6
  }

  private static Map<String, String> parseAttributes(String attrText) {
    Map<String, String> map = new LinkedHashMap<>();
    Matcher m = ATTR_PATTERN.matcher(attrText);
    while (m.find()) {
      map.put(m.group(1), unescapeXml(m.group(2)));
    }
    return map;
  }

  private static String unescapeXml(String s) {
    if (s.indexOf('&') < 0) {
      return s;
    }
    String basic =
        s.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'");
    Matcher m = NUMERIC_ENTITY_PATTERN.matcher(basic);
    StringBuilder sb = new StringBuilder(basic.length());
    while (m.find()) {
      String num = m.group(1);
      int cp =
          num.startsWith("x") || num.startsWith("X")
              ? Integer.parseInt(num.substring(1), 16)
              : Integer.parseInt(num, 10);
      m.appendReplacement(sb, Matcher.quoteReplacement(new String(Character.toChars(cp))));
    }
    m.appendTail(sb);
    return sb.toString();
  }

  private static String stripBomAndOuterQuotes(String s) {
    if (!s.isEmpty() && s.charAt(0) == '\uFEFF') {
      s = s.substring(1).trim();
    }
    if (s.length() >= 2
        && ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith("\"") && s.endsWith("\"")))) {
      s = s.substring(1, s.length() - 1).trim();
    }
    return s;
  }

  private static String nonEmptyOrNull(String s) {
    return (s == null || s.isEmpty()) ? null : s;
  }
}
