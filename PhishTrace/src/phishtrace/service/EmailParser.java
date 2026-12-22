package phishtrace.service;

import java.io.ByteArrayOutputStream;
import java.nio.charset.*;
import java.util.*;
import java.util.regex.*;

/**
 * Parser .eml berbasis aturan dengan batas ukuran dan kedalaman MIME.
 * Mendukung header duplikat, multipart bersarang, base64, quoted-printable,
 * RFC 2047 encoded-word, RFC 2231 filename*, dan message/rfc822.
 * Tidak pernah mengeksekusi lampiran atau membuka URL.
 */
public class EmailParser {
    public static final int MAX_EMAIL_BYTES = 25 * 1024 * 1024; // 25 MB
    public static final int MAX_BODY_CHARS = 5 * 1024 * 1024;   // 5 juta karakter
    public static final int MAX_ATTACHMENT_COUNT = 50;
    public static final int MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024; // 10 MB per bagian lampiran
    public static final int MAX_MIME_DEPTH = 10;
    public static final int MAX_MIME_PARTS = 200;

    private static final Pattern ENCODED_WORD = Pattern.compile("=\\?([^?]+)\\?([bBqQ])\\?([^?]*)\\?=");
    private static final Pattern BOUNDARY_PATTERN = Pattern.compile("boundary\\s*=\\s*(?:\"([^\"]+)\"|([^;\\s]+))", Pattern.CASE_INSENSITIVE);
    private static final Pattern CHARSET_PATTERN = Pattern.compile("charset\\s*=\\s*(?:\"([^\"]+)\"|([^;\\s]+))", Pattern.CASE_INSENSITIVE);

    public record Email(Map<String, List<String>> headers, String body, List<String> attachments) {
        /** Nilai pertama (paling atas) dari sebuah header. */
        public String header(String name) {
            List<String> v = headerAll(name);
            return v.isEmpty() ? "" : v.get(0);
        }

        /** Semua nilai, mis. untuk rantai Received atau Authentication-Results. */
        public List<String> headerAll(String name) {
            return headers.getOrDefault(name.toLowerCase(Locale.ROOT), List.of());
        }
    }

    private static final class ParseState {
        final List<String> attachments = new ArrayList<>();
        final StringBuilder body = new StringBuilder();
        int partsSeen = 0;

        void appendBody(String chunk) {
            if (chunk == null || chunk.isEmpty() || body.length() >= MAX_BODY_CHARS) {
                return;
            }
            int remaining = MAX_BODY_CHARS - body.length();
            if (chunk.length() <= remaining) {
                body.append(chunk);
            } else {
                body.append(chunk, 0, remaining);
            }
        }

        void addAttachment(String rawName) {
            if (attachments.size() >= MAX_ATTACHMENT_COUNT) {
                return;
            }
            attachments.add(sanitizeFilename(rawName));
        }
    }

    public static Email parse(byte[] raw) {
        Objects.requireNonNull(raw, "Data email tidak boleh null");
        if (raw.length > MAX_EMAIL_BYTES) {
            throw new IllegalArgumentException("Ukuran email melebihi batas maksimum " + (MAX_EMAIL_BYTES / (1024 * 1024)) + " MB");
        }
        if (raw.length == 0) {
            return new Email(Map.of(), "", List.of());
        }
        String text = new String(raw, StandardCharsets.ISO_8859_1).replace("\r\n", "\n").replace("\r", "\n");
        ParseState state = new ParseState();
        Map<String, List<String>> topHeaders = headers(text);
        String parsedBody = parseEntity(text, state, 0);
        state.appendBody(parsedBody);
        return new Email(Collections.unmodifiableMap(topHeaders), state.body.toString(), Collections.unmodifiableList(state.attachments));
    }

    private static Map<String, List<String>> headers(String text) {
        int split = text.indexOf("\n\n");
        String head = text.startsWith("\n") ? "" : (split < 0 ? text : text.substring(0, split));
        Map<String, List<String>> h = new LinkedHashMap<>();
        if (head.isEmpty()) return h;

        String unfolded = head.replaceAll("\n[ \t]+", " ");
        for (String line : unfolded.split("\n")) {
            int i = line.indexOf(':');
            if (i <= 0) continue;
            String key = line.substring(0, i).trim().toLowerCase(Locale.ROOT);
            if (key.isEmpty()) continue;
            String rawVal = line.substring(i + 1).trim();
            String utf8Val = new String(rawVal.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
            h.computeIfAbsent(key, k -> new ArrayList<>()).add(decodeWords(utf8Val));
        }
        return h;
    }

    private static String first(Map<String, List<String>> h, String name) {
        List<String> list = h.get(name.toLowerCase(Locale.ROOT));
        return (list == null || list.isEmpty()) ? "" : list.get(0);
    }

    /**
     * Mengekstrak parameter biasa (filename=) atau RFC 2231 (filename*=, filename*0*=, filename*1*=).
     * Segmen continuation diurutkan berdasarkan indeks numerik.
     */
    private static String parameter(String header, String key) {
        if (header == null || header.isEmpty()) return "";
        Pattern p = Pattern.compile(
                "(?i)(?:^|;)\\s*" + Pattern.quote(key) + "(?:\\*(\\d+))?(\\*)?\\s*=\\s*(\"[^\"]*\"|[^;]*)");
        Matcher m = p.matcher(header);
        TreeMap<Integer, String[]> segments = new TreeMap<>();
        int fallbackOrder = 10000;
        while (m.find()) {
            int idx = m.group(1) != null ? Integer.parseInt(m.group(1)) : fallbackOrder++;
            boolean encoded = m.group(2) != null;
            String raw = m.group(3).trim();
            if (raw.length() >= 2 && raw.startsWith("\"") && raw.endsWith("\"")) {
                raw = raw.substring(1, raw.length() - 1);
            }
            segments.put(idx, new String[]{raw, encoded ? "1" : "0"});
        }
        if (segments.isEmpty()) return "";

        StringBuilder value = new StringBuilder();
        Charset cs = StandardCharsets.UTF_8;
        boolean firstSegment = true;
        for (String[] seg : segments.values()) {
            String part = seg[0];
            boolean encoded = "1".equals(seg[1]);
            if (encoded) {
                if (firstSegment) {
                    String[] pieces = part.split("'", 3);
                    if (pieces.length == 3) {
                        cs = charset(pieces[0]);
                        part = pieces[2];
                    }
                }
                value.append(percentDecode(part, cs));
            } else {
                value.append(decodeWords(part));
            }
            firstSegment = false;
        }
        return value.toString();
    }

    private static String percentDecode(String part, Charset cs) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < part.length(); i++) {
            char ch = part.charAt(i);
            if (ch == '%' && i + 2 < part.length()
                    && isHex(part.charAt(i + 1)) && isHex(part.charAt(i + 2))) {
                out.write((hexVal(part.charAt(i + 1)) << 4) | hexVal(part.charAt(i + 2)));
                i += 2;
            } else {
                out.write((byte) ch);
            }
        }
        return new String(out.toByteArray(), cs);
    }

    /** Dekode MIME encoded-word (RFC 2047) dengan aman tanpa crash pada input malformed. */
    private static String decodeWords(String value) {
        if (value == null || !value.contains("=?")) return value == null ? "" : value;
        Matcher m = ENCODED_WORD.matcher(value.replaceAll("\\?=\\s+=\\?", "?==?"));
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String decoded;
            try {
                byte[] data = m.group(2).equalsIgnoreCase("B")
                        ? Base64.getMimeDecoder().decode(m.group(3))
                        : quoted(m.group(3).replace('_', ' '));
                decoded = new String(data, charset(m.group(1)));
            } catch (IllegalArgumentException e) {
                decoded = m.group(0); // Pertahankan apa adanya jika malformed
            }
            m.appendReplacement(out, Matcher.quoteReplacement(decoded));
        }
        m.appendTail(out);
        return out.toString();
    }

    private static Charset charset(String name) {
        if (name == null || name.isBlank()) return StandardCharsets.UTF_8;
        try {
            return Charset.forName(name.trim());
        } catch (IllegalArgumentException e) {
            return StandardCharsets.UTF_8;
        }
    }

    private static byte[] quoted(String s) {
        s = s.replace("=\n", "");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '=' && i + 2 < s.length()
                    && isHex(s.charAt(i + 1)) && isHex(s.charAt(i + 2))) {
                out.write((hexVal(s.charAt(i + 1)) << 4) | hexVal(s.charAt(i + 2)));
                i += 2;
            } else {
                out.write((byte) ch);
            }
        }
        return out.toByteArray();
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static int hexVal(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        return 10 + (c - 'A');
    }

    /** Menghapus path traversal, drive letter, dan karakter kontrol dari nama lampiran. */
    static String sanitizeFilename(String raw) {
        if (raw == null || raw.isBlank()) return "(tanpa nama)";
        String clean = raw.replace('\\', '/');
        int slash = clean.lastIndexOf('/');
        if (slash >= 0) clean = clean.substring(slash + 1);
        clean = clean.replaceAll("[\\p{Cntrl}]", "").trim();
        clean = clean.replaceAll("^[A-Za-z]:", "").trim();
        while (clean.startsWith("..")) {
            clean = clean.substring(2);
        }
        if (clean.isEmpty() || clean.equals(".")) return "(tanpa nama)";
        return clean.length() > 180 ? clean.substring(0, 180) : clean;
    }

    private static String parseEntity(String text, ParseState state, int depth) {
        if (depth > MAX_MIME_DEPTH) {
            throw new IllegalArgumentException("MIME bersarang terlalu dalam (maks " + MAX_MIME_DEPTH + ")");
        }
        if (++state.partsSeen > MAX_MIME_PARTS) {
            return "";
        }

        Map<String, List<String>> h = headers(text);
        int split = text.indexOf("\n\n");
        String rawBody = text.startsWith("\n") ? text.substring(1) : (split < 0 ? "" : text.substring(split + 2));

        String type = first(h, "content-type");
        String lowerType = type.toLowerCase(Locale.ROOT);
        String disposition = first(h, "content-disposition");
        String lowerDisp = disposition.toLowerCase(Locale.ROOT);

        String name = parameter(disposition, "filename");
        if (name.isEmpty()) name = parameter(type, "name");

        // Dukungan nested email message/rfc822 tanpa mengeksekusi lampiran
        if (lowerType.startsWith("message/rfc822")) {
            String nestedText = decodeBodyText(rawBody, first(h, "content-transfer-encoding"), type);
            Map<String, List<String>> nestedHeaders = headers(nestedText);
            StringBuilder nestedSummary = new StringBuilder();
            for (String hdr : new String[]{"from", "reply-to", "return-path", "subject"}) {
                String v = first(nestedHeaders, hdr);
                if (!v.isEmpty()) nestedSummary.append(hdr).append(": ").append(v).append('\n');
            }
            nestedSummary.append(parseEntity(nestedText, state, depth + 1));
            return nestedSummary.toString();
        }

        boolean readable = lowerType.isEmpty() || lowerType.startsWith("text/") || lowerType.startsWith("multipart/");
        if (lowerDisp.startsWith("attachment") || !name.isEmpty() || !readable) {
            if (rawBody.length() > MAX_ATTACHMENT_BYTES) {
                state.addAttachment((name.isEmpty() ? "(tanpa nama)" : name) + " [melebihi batas ukuran]");
            } else {
                state.addAttachment(name);
            }
            return "";
        }

        Matcher b = BOUNDARY_PATTERN.matcher(type);
        if (lowerType.startsWith("multipart/") && b.find()) {
            String boundary = b.group(1) != null ? b.group(1) : b.group(2);
            if (boundary != null && !boundary.isEmpty()) {
                String delimiter = "--" + boundary;
                String[] parts = rawBody.split(Pattern.quote(delimiter));
                StringBuilder all = new StringBuilder();
                for (int i = 1; i < parts.length; i++) {
                    String part = parts[i];
                    if (part.startsWith("--")) break; // Closing boundary
                    int nl = part.indexOf('\n');
                    if (nl < 0) continue;
                    all.append(parseEntity(part.substring(nl + 1), state, depth + 1)).append('\n');
                    if (all.length() >= MAX_BODY_CHARS) break;
                }
                return all.toString();
            }
        }

        return decodeBodyText(rawBody, first(h, "content-transfer-encoding"), type);
    }

    private static String decodeBodyText(String rawBody, String transferEncoding, String contentType) {
        String enc = transferEncoding == null ? "" : transferEncoding.trim().toLowerCase(Locale.ROOT);
        byte[] bytes;
        if (enc.equals("base64")) {
            try {
                bytes = Base64.getMimeDecoder().decode(rawBody.trim());
            } catch (IllegalArgumentException e) {
                // Fallback aman jika base64 malformed agar aplikasi tidak crash
                bytes = rawBody.getBytes(StandardCharsets.ISO_8859_1);
            }
        } else if (enc.equals("quoted-printable")) {
            bytes = quoted(rawBody);
        } else {
            bytes = rawBody.getBytes(StandardCharsets.ISO_8859_1);
        }

        Matcher cs = CHARSET_PATTERN.matcher(contentType == null ? "" : contentType);
        Charset targetCharset = StandardCharsets.UTF_8;
        if (cs.find()) {
            String csName = cs.group(1) != null ? cs.group(1) : cs.group(2);
            targetCharset = charset(csName);
        }
        return new String(bytes, targetCharset);
    }
}
