package phishtrace.service;

import java.net.IDN;
import java.util.*;
import java.util.regex.*;

/**
 * Analisis berbasis aturan (rule-based) secara lokal tanpa akses jaringan.
 * Suspicion score adalah indikator kecurigaan, BUKAN probabilitas atau keputusan final.
 */
public class PhishingAnalyzer {
    private static final Set<String> SHORTENERS = Set.of(
            "bit.ly", "tinyurl.com", "t.co", "is.gd", "s.id", "cutt.ly",
            "rb.gy", "ow.ly", "shorturl.at", "goo.gl", "buff.ly");

    /**
     * Subset Public Suffix List umum (tanpa dependensi eksternal) untuk memisahkan
     * registrable domain dari subdomain pada ccTLD bertingkat dua.
     */
    private static final Set<String> MULTI_LEVEL_SUFFIXES = Set.of(
            "co.id", "ac.id", "go.id", "or.id", "web.id", "sch.id", "net.id", "my.id", "biz.id", "mil.id",
            "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
            "com.au", "net.au", "org.au", "edu.au", "gov.au",
            "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
            "com.sg", "edu.sg", "gov.sg", "org.sg", "net.sg",
            "com.my", "net.my", "org.my", "edu.my", "gov.my",
            "co.nz", "net.nz", "org.nz", "ac.nz", "govt.nz",
            "co.in", "net.in", "org.in", "ac.in", "gov.in",
            "com.br", "net.br", "org.br", "gov.br",
            "com.mx", "org.mx", "gob.mx", "edu.mx",
            "co.kr", "or.kr", "ac.kr", "go.kr",
            "com.cn", "net.cn", "org.cn", "edu.cn", "gov.cn");

    private static final Pattern URL_WITH_SCHEME = Pattern.compile("https?://[^\\s\"'<>]+", Pattern.CASE_INSENSITIVE);
    private static final Pattern URL_NO_SCHEME = Pattern.compile(
            "(?<![\\w@/.])(www\\.[\\p{L}\\p{N}-]+(?:\\.[\\p{L}\\p{N}-]+)+(?::\\d{1,5})?(?:/[^\\s\"'<>]*)?)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ANCHOR = Pattern.compile(
            "<a\\s[^>]*href\\s*=\\s*[\"']?((?:https?://|www\\.)[^\"'\\s>]+)[^>]*>(.*?)</a>",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern RISKY_EXT = Pattern.compile(
            ".*\\.(exe|scr|js|vbs|bat|cmd|ps1|jar|html?|zip|iso|lnk|docm|xlsm|pptm)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern AUTH_FAIL = Pattern.compile("(?i)\\b(spf|dkim|dmarc)=fail\\b");
    private static final Pattern AUTH_SOFTFAIL = Pattern.compile("(?i)\\b(spf|dkim|dmarc)=softfail\\b");
    private static final String[] SUSPICIOUS_WORDS = {
            "urgent", "segera", "password", "kata sandi", "otp", "verify", "verifikasi", "diblokir"
    };

    public static String analyze(EmailParser.Email mail) {
        Objects.requireNonNull(mail, "Email tidak boleh null");
        Map<String, Integer> found = new LinkedHashMap<>(); // indikator unik -> bobot

        String fromRaw = mail.header("From");
        String from = domain(fromRaw);
        for (String name : new String[]{"Reply-To", "Return-Path"}) {
            String d = domain(mail.header(name));
            if (!d.isEmpty() && !from.isEmpty() && !base(d).equals(base(from))) {
                found.put("Domain " + name + " berbeda dari From: " + d + " (berpotensi mengalihkan balasan/bounce)", 20);
            }
        }

        String normalizedBody = mail.body().replace("&amp;", "&");
        Set<String> urls = extractUrls(normalizedBody);

        for (String url : urls) {
            String host = host(url);
            if (host.isEmpty()) continue;

            if (url.matches("(?i)^(?:https?://)?[^/?#]*@.*")) {
                found.put("URL menyisipkan '@' untuk menyamarkan tujuan sebenarnya: " + url, 30);
            }
            if (isIp(host)) {
                found.put("URL memakai alamat IP langsung (bukan nama domain): " + host, 30);
            } else if (SHORTENERS.contains(host)) {
                found.put("URL shortener menyembunyikan domain tujuan akhir: " + host, 20);
            } else if (!from.isEmpty() && !base(host).equals(base(from))) {
                if (looksAlike(base(host), base(from))) {
                    found.put("Domain mirip pengirim (kemungkinan typosquatting/lookalike): " + host, 40);
                } else {
                    found.put("Domain tautan berbeda dari pengirim: " + host, 15);
                }
            }
            if (host.contains("xn--")) {
                found.put("Domain punycode (IDN, periksa potensi homoglyph): " + host, 20);
            } else if (containsNonAscii(urlHostRaw(url))) {
                found.put("Domain mengandung karakter Unicode non-ASCII (potensi homoglyph): " + urlHostRaw(url), 20);
            }
        }

        Matcher a = ANCHOR.matcher(mail.body());
        while (a.find()) {
            String targetUrl = a.group(1);
            String targetHost = host(targetUrl);
            String shownText = a.group(2).replaceAll("<[^>]*>", "").trim().toLowerCase(Locale.ROOT);
            if (shownText.matches("(https?://|www\\.)\\S+")) {
                String shownHost = host(shownText.startsWith("www.") ? "http://" + shownText : shownText);
                if (!shownHost.isEmpty() && !targetHost.isEmpty() && !base(shownHost).equals(base(targetHost))) {
                    found.put("Teks tautan menampilkan " + shownHost + " tetapi menuju " + targetHost, 40);
                }
            }
        }

        String authHeaders = String.join(" ", mail.headerAll("Authentication-Results"));
        if (AUTH_FAIL.matcher(authHeaders).find()) {
            found.put("Header Authentication-Results melaporkan SPF/DKIM/DMARC fail (klaim header, tidak diverifikasi ulang)", 30);
        } else if (AUTH_SOFTFAIL.matcher(authHeaders).find()) {
            found.put("Header Authentication-Results melaporkan softfail (klaim header, tidak diverifikasi ulang)", 10);
        }

        for (String file : mail.attachments()) {
            if (RISKY_EXT.matcher(file).matches()) {
                found.put("Lampiran berisiko (ekstensi dapat dieksekusi/arsip/makro): " + file, 20);
            }
        }

        String text = (mail.header("Subject") + " " + mail.body()).toLowerCase(Locale.ROOT);
        for (String word : SUSPICIOUS_WORDS) {
            if (Pattern.compile("\\b" + Pattern.quote(word) + "\\b").matcher(text).find()) {
                found.put("Kata mencurigakan (indikasi urgensi/kredensial): " + word, 10);
            }
        }

        int score = Math.min(100, found.values().stream().mapToInt(Integer::intValue).sum());
        return "From    : " + mail.header("From")
                + "\nTo      : " + mail.header("To")
                + "\nSubject : " + mail.header("Subject")
                + "\nDate    : " + mail.header("Date")
                + "\nReceived: " + mail.headerAll("Received").size() + " header"
                + "\nLampiran: " + mail.attachments()
                + "\nURL     : " + urls
                + "\n\nSuspicion score: " + score + "/100 (indikator, bukan probabilitas maupun kepastian)\n- "
                + (found.isEmpty() ? "Tidak ada indikator" : String.join("\n- ", found.keySet())) + "\n";
    }

    private static Set<String> extractUrls(String body) {
        Set<String> urls = new LinkedHashSet<>();
        Matcher m = URL_WITH_SCHEME.matcher(body);
        while (m.find()) {
            urls.add(trimTrailingPunctuation(m.group()));
        }
        Matcher nw = URL_NO_SCHEME.matcher(body);
        while (nw.find()) {
            String candidate = trimTrailingPunctuation(nw.group(1));
            boolean alreadyCovered = false;
            String lower = candidate.toLowerCase(Locale.ROOT);
            for (String existing : urls) {
                if (existing.toLowerCase(Locale.ROOT).contains(lower)) {
                    alreadyCovered = true;
                    break;
                }
            }
            if (!alreadyCovered) {
                urls.add("http://" + candidate);
            }
        }
        return urls;
    }

    private static String trimTrailingPunctuation(String url) {
        return url.replaceAll("[.,;:!?)\\]]+$", "");
    }

    private static String domain(String address) {
        if (address == null || address.isEmpty()) return "";
        Matcher m = Pattern.compile("@([\\p{L}\\p{N}.-]+)").matcher(address);
        String d = "";
        while (m.find()) d = m.group(1);
        return normalize(d);
    }

    private static String urlHostRaw(String url) {
        String h = url.replaceFirst("(?i)^https?://", "").split("[/?#\\\\]", 2)[0];
        h = h.substring(h.lastIndexOf('@') + 1);
        if (h.startsWith("[")) {
            int close = h.indexOf(']');
            return close > 0 ? h.substring(0, close + 1) : "";
        }
        return h.replaceFirst(":\\d*$", "").toLowerCase(Locale.ROOT).replaceAll("\\.+$", "");
    }

    /** Ambil host ternormalisasi (ASCII/punycode): buang skema, path, kredensial, dan port. */
    static String host(String url) {
        if (url == null || url.isEmpty()) return "";
        String raw = urlHostRaw(url);
        if (raw.isEmpty() || raw.startsWith("[")) return raw;
        // Validasi port jika ada di URL asli
        String authority = url.replaceFirst("(?i)^https?://", "").split("[/?#\\\\]", 2)[0];
        authority = authority.substring(authority.lastIndexOf('@') + 1);
        if (authority.contains(":")) {
            String portPart = authority.substring(authority.lastIndexOf(':') + 1);
            if (!portPart.isEmpty()) {
                try {
                    int port = Integer.parseInt(portPart);
                    if (port < 1 || port > 65535) return "";
                } catch (NumberFormatException e) {
                    return "";
                }
            }
        }
        return normalize(raw);
    }

    private static boolean containsNonAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 127) return true;
        }
        return false;
    }

    private static String normalize(String h) {
        String clean = h.toLowerCase(Locale.ROOT).replaceAll("\\.+$", "");
        if (clean.isEmpty()) return "";
        try {
            return IDN.toASCII(clean);
        } catch (IllegalArgumentException e) {
            return clean;
        }
    }

    /** IPv4 (oktet 0-255), IPv6, IP desimal (0..4294967295), heksadesimal, atau oktal. */
    private static boolean isIp(String h) {
        String octet = "(25[0-5]|2[0-4]\\d|1?\\d?\\d)";
        if (h.matches(octet + "(\\." + octet + "){3}")) return true;
        if (h.startsWith("[") && h.endsWith("]") && h.contains(":")) return true;
        if (h.matches("0[0-7]{0,3}(\\.0[0-7]{0,3}){3}")) return true; // IPv4 oktal
        if (h.matches("0x[0-9a-f]{1,8}")) return true;                // IPv4 heksadesimal
        if (h.matches("\\d{8,10}")) {
            try {
                long value = Long.parseLong(h);
                return value >= 0 && value <= 4294967295L;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return false;
    }

    /** Mengambil registrable domain menggunakan subset Public Suffix List umum. */
    private static String base(String host) {
        if (host == null || host.isEmpty()) return "";
        String[] p = host.split("\\.");
        if (p.length <= 2) return host;
        String lastTwo = p[p.length - 2] + "." + p[p.length - 1];
        int take = MULTI_LEVEL_SUFFIXES.contains(lastTwo) ? 3 : 2;
        return String.join(".", Arrays.copyOfRange(p, Math.max(0, p.length - take), p.length));
    }

    private static boolean looksAlike(String a, String b) {
        String x = skeleton(a), y = skeleton(b);
        return x.equals(y) || (Math.min(x.length(), y.length()) >= 8 && distance(x, y) <= 1);
    }

    private static String skeleton(String s) {
        return s.replace("rn", "m").replace('0', 'o').replace('1', 'l').replace("-", "");
    }

    private static int distance(String a, String b) { // Levenshtein
        int[] row = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) row[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            int diagonal = row[0];
            row[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int up = row[j];
                row[j] = Math.min(Math.min(row[j] + 1, row[j - 1] + 1),
                        diagonal + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1));
                diagonal = up;
            }
        }
        return row[b.length()];
    }
}
