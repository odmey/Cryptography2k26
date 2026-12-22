import phishtrace.service.*;

public class AnalyzerTest {
    static int failed;

    static void expect(String name, String body, String text, boolean present) {
        String mail = "From: cs@bankcontoh.co.id\nContent-Type: text/html\n\n" + body;
        boolean ok = PhishingAnalyzer.analyze(EmailParser.parse(mail.getBytes())).contains(text) == present;
        System.out.println((ok ? "LULUS " : "GAGAL ") + name);
        if (!ok) failed++;
    }

    public static void main(String[] args) {
        expect("IP valid terdeteksi", "http://192.0.2.1:8080/a", "alamat IP", true);
        expect("IP desimal terdeteksi", "http://3221225985/", "alamat IP", true);
        expect("999.999.999.999 bukan IP", "http://999.999.999.999/", "alamat IP", false);
        expect("Trik @", "http://bankcontoh.co.id@penipu.example/", "menyamarkan", true);
        expect("Domain mirip", "http://bankc0ntoh.co.id/", "mirip", true);
        expect("Teks tautan palsu", "<a href=\"http://penipu.example\">www.bankcontoh.co.id</a>", "Teks tautan", true);
        expect("Subdomain sah", "Info: https://www.bankcontoh.co.id/promo.", "Tidak ada indikator", true);
        expect("Email biasa", "Rapat besok pukul 10.", "Tidak ada indikator", true);

        // Pengujian tambahan hasil revisi
        expect("IP heksadesimal terdeteksi", "http://0x7f000001/login", "alamat IP", true);
        expect("IP oktal terdeteksi", "http://0300.0.02.01/login", "alamat IP", true);
        expect("URL shortener terdeteksi", "Klik https://bit.ly/cek-akun", "shortener", true);
        expect("Domain punycode terdeteksi", "https://xn--b1aew.example/", "punycode", true);
        expect("URL tanpa protokol terdeteksi", "Kunjungi www.penipu.example/login sekarang", "berbeda dari pengirim", true);

        String replyMismatch = "From: cs@bankcontoh.co.id\nReply-To: support@penipu.example\nContent-Type: text/plain\n\nHalo.";
        check("Reply-To berbeda terdeteksi",
                PhishingAnalyzer.analyze(EmailParser.parse(replyMismatch.getBytes())).contains("Reply-To berbeda"));

        String spfFail = "From: cs@bankcontoh.co.id\nAuthentication-Results: mx.example; spf=fail\nContent-Type: text/plain\n\nHalo.";
        check("SPF fail terdeteksi",
                PhishingAnalyzer.analyze(EmailParser.parse(spfFail.getBytes())).contains("SPF/DKIM/DMARC fail"));

        String badB64 = "From: cs@bankcontoh.co.id\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n!!!NOT_BASE64!!!";
        check("Base64 malformed tidak crash", EmailParser.parse(badB64.getBytes()) != null);

        String traversal = "From: a@b.example\nContent-Type: multipart/mixed; boundary=z\n\n"
                + "--z\nContent-Disposition: attachment; filename=\"../../windows/evil.exe\"\n\nX\n--z--\n";
        var parsedTrav = EmailParser.parse(traversal.getBytes());
        check("Path traversal nama lampiran disanitasi", parsedTrav.attachments().contains("evil.exe"));

        String rfc822 = "From: luar@aman.example\nContent-Type: multipart/mixed; boundary=m\n\n"
                + "--m\nContent-Type: message/rfc822\n\n"
                + "From: cs@bankcontoh.co.id\nSubject: Diteruskan\n\nKlik http://192.0.2.5/login\n--m--\n";
        var parsedNested = EmailParser.parse(rfc822.getBytes());
        check("message/rfc822 dianalisis", parsedNested.body().contains("192.0.2.5"));

        if (failed > 0) System.exit(1);
    }

    static void check(String name, boolean ok) {
        System.out.println((ok ? "LULUS " : "GAGAL ") + name);
        if (!ok) failed++;
    }
}
