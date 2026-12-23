package phishtrace.ui;

import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.IOException;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;
import javax.swing.*;
import javax.swing.border.*;
import phishtrace.crypto.KeyManagementService;
import phishtrace.service.*;

public class MainFrame extends JFrame {
    private static final Path DEFAULT_KEYSTORE = Path.of("keystore", "investigator.p12");
    private static final Path DEFAULT_EVIDENCE_ROOT = Path.of("evidence");

    // Palet warna modern bertema forensik digital
    private static final Color HEADER_BG = new Color(20, 36, 62);
    private static final Color HEADER_MUTED = new Color(184, 199, 222);
    private static final Color APP_BG = new Color(243, 246, 250);
    private static final Color CARD_BG = Color.WHITE;
    private static final Color CONSOLE_BG = new Color(250, 252, 255);
    private static final Color BORDER_COLOR = new Color(214, 222, 234);
    private static final Color TEXT_DARK = new Color(26, 36, 52);
    private static final Color TEXT_MUTED = new Color(96, 110, 130);

    private static final Color ACCENT_BLUE = new Color(29, 78, 166);
    private static final Color ACCENT_TEAL = new Color(15, 118, 110);
    private static final Color ACCENT_SLATE = new Color(71, 85, 105);
    private static final Color ACCENT_INDIGO = new Color(67, 56, 202);
    private static final Color ACCENT_GREEN = new Color(22, 121, 79);
    private static final Color ACCENT_RED = new Color(185, 28, 28);
    private static final Color DISABLED_BG = new Color(218, 224, 232);

    private final JTextArea output = new JTextArea();
    private final JLabel statusLabel = new JLabel("Siap menganalisis email");
    private final JLabel statusDot = new JLabel("●");
    private final JProgressBar progressBar = new JProgressBar();

    private final JLabel emailCardValue = new JLabel("Belum ada email");
    private final JLabel packageCardValue = new JLabel("Belum ada paket");
    private final JLabel keyCardValue = new JLabel("Terkunci");

    private final List<JButton> actionButtons = new ArrayList<>();
    private final JButton exportButton;
    private final JButton clearButton;

    private byte[] email;
    private String emailName;
    private byte[] verifiedEmail;
    private String verifiedCaseName;
    private KeyManagementService keyService;
    private EvidenceService evidence;

    private interface Task<T> { T run() throws Exception; }

    public MainFrame() {
        super("PhishTrace — Cryptographic Email Forensics");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setSize(980, 650);
        setMinimumSize(new Dimension(820, 520));
        setLocationRelativeTo(null);
        getContentPane().setBackground(APP_BG);
        setLayout(new BorderLayout(0, 0));

        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // Fallback ke LookAndFeel default jika system L&F gagal
        }

        // ---- Header Banner ----
        JPanel header = createHeader();
        add(header, BorderLayout.NORTH);

        // ---- Center Content ----
        JPanel center = new JPanel(new BorderLayout(0, 12));
        center.setBackground(APP_BG);
        center.setBorder(new EmptyBorder(14, 16, 12, 16));

        // Toolbar aksi dalam panel kartu
        JPanel toolbarCard = new JPanel(new BorderLayout(8, 0));
        toolbarCard.setBackground(CARD_BG);
        toolbarCard.setBorder(new CompoundBorder(
                new LineBorder(BORDER_COLOR, 1, true),
                new EmptyBorder(10, 12, 10, 12)));

        JPanel leftActions = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        leftActions.setOpaque(false);

        addActionButton(leftActions, "Import .eml", ACCENT_BLUE, this::importEmail);
        addActionButton(leftActions, "Amankan Bukti", ACCENT_TEAL, this::secureEvidence);
        addActionButton(leftActions, "Verifikasi Paket", ACCENT_INDIGO, this::verifyPackage);
        addActionButton(leftActions, "Backup KeyStore", ACCENT_SLATE, this::backupKeyStore);

        exportButton = createStyledButton("Ekspor Email", ACCENT_GREEN);
        exportButton.setEnabled(false);
        exportButton.addActionListener(e -> exportVerifiedEmail());
        leftActions.add(exportButton);

        clearButton = createOutlineButton("Bersihkan");
        clearButton.addActionListener(e -> {
            output.setText(welcomeText());
            setStatus(ACCENT_GREEN, "Tampilan log dibersihkan");
        });

        JPanel rightActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        rightActions.setOpaque(false);
        rightActions.add(clearButton);

        toolbarCard.add(leftActions, BorderLayout.WEST);
        toolbarCard.add(rightActions, BorderLayout.EAST);

        // Strip kartu ringkasan status
        JPanel cardsRow = new JPanel(new GridLayout(1, 3, 12, 0));
        cardsRow.setOpaque(false);
        cardsRow.add(createInfoCard("EMAIL AKTIF", emailCardValue, ACCENT_BLUE));
        cardsRow.add(createInfoCard("STATUS PAKET BUKTI", packageCardValue, ACCENT_TEAL));
        cardsRow.add(createInfoCard("KEYSTORE PKCS12", keyCardValue, ACCENT_SLATE));

        JPanel topStack = new JPanel(new BorderLayout(0, 10));
        topStack.setOpaque(false);
        topStack.add(toolbarCard, BorderLayout.NORTH);
        topStack.add(cardsRow, BorderLayout.SOUTH);

        // Console output card
        JPanel consoleCard = new JPanel(new BorderLayout());
        consoleCard.setBackground(CARD_BG);
        consoleCard.setBorder(new LineBorder(BORDER_COLOR, 1, true));

        JPanel consoleHeader = new JPanel(new BorderLayout());
        consoleHeader.setBackground(new Color(247, 249, 252));
        consoleHeader.setBorder(new CompoundBorder(
                new MatteBorder(0, 0, 1, 0, BORDER_COLOR),
                new EmptyBorder(8, 12, 8, 12)));
        JLabel consoleTitle = new JLabel("HASIL ANALISIS & LOG VERIFIKASI");
        consoleTitle.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 11));
        consoleTitle.setForeground(TEXT_MUTED);
        JLabel consoleHint = new JLabel("Mode Offline · Tidak membuka URL atau mengeksekusi lampiran");
        consoleHint.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 11));
        consoleHint.setForeground(TEXT_MUTED);
        consoleHeader.add(consoleTitle, BorderLayout.WEST);
        consoleHeader.add(consoleHint, BorderLayout.EAST);

        output.setEditable(false);
        output.setLineWrap(true);
        output.setWrapStyleWord(true);
        output.setBackground(CONSOLE_BG);
        output.setForeground(TEXT_DARK);
        output.setCaretColor(TEXT_DARK);
        output.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        output.setBorder(new EmptyBorder(12, 14, 12, 14));
        output.setText(welcomeText());

        JScrollPane scroll = new JScrollPane(output);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.getViewport().setBackground(CONSOLE_BG);

        consoleCard.add(consoleHeader, BorderLayout.NORTH);
        consoleCard.add(scroll, BorderLayout.CENTER);

        center.add(topStack, BorderLayout.NORTH);
        center.add(consoleCard, BorderLayout.CENTER);
        add(center, BorderLayout.CENTER);

        // ---- Footer Status Bar ----
        JPanel footer = new JPanel(new BorderLayout(10, 0));
        footer.setBackground(Color.WHITE);
        footer.setBorder(new CompoundBorder(
                new MatteBorder(1, 0, 0, 0, BORDER_COLOR),
                new EmptyBorder(7, 16, 7, 16)));

        JPanel statusLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        statusLeft.setOpaque(false);
        statusDot.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 11));
        statusDot.setForeground(ACCENT_GREEN);
        statusLabel.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
        statusLabel.setForeground(TEXT_DARK);
        statusLeft.add(statusDot);
        statusLeft.add(statusLabel);

        progressBar.setIndeterminate(true);
        progressBar.setVisible(false);
        progressBar.setPreferredSize(new Dimension(150, 10));

        footer.add(statusLeft, BorderLayout.WEST);
        footer.add(progressBar, BorderLayout.EAST);
        add(footer, BorderLayout.SOUTH);
    }

    private JPanel createHeader() {
        JPanel header = new JPanel(new BorderLayout(12, 0));
        header.setBackground(HEADER_BG);
        header.setBorder(new EmptyBorder(16, 20, 16, 20));

        JPanel titleBox = new JPanel();
        titleBox.setOpaque(false);
        titleBox.setLayout(new BoxLayout(titleBox, BoxLayout.Y_AXIS));

        JLabel title = new JLabel("PhishTrace");
        title.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 22));
        title.setForeground(Color.WHITE);

        JLabel subtitle = new JLabel("Cryptographic Email Forensics System  ·  Evidence Integrity & Report Authentication");
        subtitle.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
        subtitle.setForeground(HEADER_MUTED);

        titleBox.add(title);
        titleBox.add(Box.createVerticalStrut(2));
        titleBox.add(subtitle);

        JLabel badge = new JLabel("SHA-256  |  AES-256-GCM  |  RSA-3072");
        badge.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 11));
        badge.setForeground(new Color(219, 234, 254));
        badge.setOpaque(true);
        badge.setBackground(new Color(32, 56, 94));
        badge.setBorder(new CompoundBorder(
                new LineBorder(new Color(62, 92, 138), 1, true),
                new EmptyBorder(6, 12, 6, 12)));

        JPanel badgeWrap = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 8));
        badgeWrap.setOpaque(false);
        badgeWrap.add(badge);

        header.add(titleBox, BorderLayout.WEST);
        header.add(badgeWrap, BorderLayout.EAST);
        return header;
    }

    private JPanel createInfoCard(String labelText, JLabel valueLabel, Color accent) {
        JPanel card = new JPanel(new BorderLayout(0, 4));
        card.setBackground(CARD_BG);
        card.setBorder(new CompoundBorder(
                new LineBorder(BORDER_COLOR, 1, true),
                new CompoundBorder(
                        new MatteBorder(0, 4, 0, 0, accent),
                        new EmptyBorder(9, 12, 9, 12))));

        JLabel label = new JLabel(labelText);
        label.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 10));
        label.setForeground(TEXT_MUTED);

        valueLabel.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 13));
        valueLabel.setForeground(TEXT_DARK);

        card.add(label, BorderLayout.NORTH);
        card.add(valueLabel, BorderLayout.CENTER);
        return card;
    }

    private void addActionButton(JPanel panel, String label, Color bg, Runnable action) {
        JButton b = createStyledButton(label, bg);
        b.addActionListener(e -> action.run());
        actionButtons.add(b);
        panel.add(b);
    }

    private JButton createStyledButton(String label, Color baseColor) {
        JButton b = new JButton(label) {
            @Override
            public void setEnabled(boolean enabled) {
                super.setEnabled(enabled);
                setBackground(enabled ? baseColor : DISABLED_BG);
                setForeground(enabled ? Color.WHITE : TEXT_MUTED);
            }
        };
        b.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 12));
        b.setFocusPainted(false);
        b.setBorderPainted(false);
        b.setOpaque(true);
        b.setContentAreaFilled(true);
        b.setBackground(baseColor);
        b.setForeground(Color.WHITE);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setBorder(new EmptyBorder(9, 15, 9, 15));

        Color hoverColor = baseColor.brighter();
        b.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseEntered(MouseEvent e) {
                if (b.isEnabled()) b.setBackground(hoverColor);
            }

            @Override
            public void mouseExited(MouseEvent e) {
                if (b.isEnabled()) b.setBackground(baseColor);
            }
        });
        return b;
    }

    private JButton createOutlineButton(String label) {
        JButton b = new JButton(label);
        b.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
        b.setFocusPainted(false);
        b.setOpaque(true);
        b.setBackground(Color.WHITE);
        b.setForeground(TEXT_MUTED);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setBorder(new CompoundBorder(
                new LineBorder(BORDER_COLOR, 1, true),
                new EmptyBorder(8, 13, 8, 13)));
        b.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseEntered(MouseEvent e) {
                if (b.isEnabled()) {
                    b.setBackground(new Color(245, 247, 250));
                    b.setForeground(TEXT_DARK);
                }
            }

            @Override
            public void mouseExited(MouseEvent e) {
                b.setBackground(Color.WHITE);
                b.setForeground(TEXT_MUTED);
            }
        });
        return b;
    }

    private String welcomeText() {
        return "Selamat datang di PhishTrace.\n\n"
                + "Alur penggunaan:\n"
                + "  1. Klik 'Import .eml' untuk mem-parsing & menganalisis indikator phishing.\n"
                + "  2. Klik 'Amankan Bukti' untuk mengenkripsi email & menandatangani manifest.\n"
                + "  3. Klik 'Backup KeyStore' untuk menyimpan salinan cadangan PKCS12.\n"
                + "  4. Klik 'Verifikasi Paket' untuk memeriksa keutuhan folder CASE-...\n"
                + "  5. Klik 'Ekspor Email' setelah verifikasi berhasil.\n";
    }

    private void setStatus(Color dotColor, String message) {
        statusDot.setForeground(dotColor);
        statusLabel.setText(message);
    }

    private void updateKeyCard() {
        if (keyService != null && evidence != null) {
            keyCardValue.setText("Terbuka (enc & sign)");
            keyCardValue.setForeground(ACCENT_GREEN);
        } else {
            keyCardValue.setText("Terkunci");
            keyCardValue.setForeground(TEXT_DARK);
        }
    }

    private void setBusy(boolean busy, String message) {
        setCursor(Cursor.getPredefinedCursor(busy ? Cursor.WAIT_CURSOR : Cursor.DEFAULT_CURSOR));
        progressBar.setVisible(busy);
        setStatus(busy ? ACCENT_BLUE : ACCENT_GREEN, message);
        for (JButton b : actionButtons) {
            b.setEnabled(!busy);
        }
        clearButton.setEnabled(!busy);
        exportButton.setEnabled(!busy && verifiedEmail != null);
    }

    private <T> void runAsync(String busyMessage, Task<T> task, java.util.function.Consumer<T> onSuccess) {
        setBusy(true, busyMessage);
        new SwingWorker<T, Void>() {
            @Override
            protected T doInBackground() throws Exception {
                return task.run();
            }

            @Override
            protected void done() {
                setBusy(false, "Siap");
                updateKeyCard();
                try {
                    T result = get();
                    if (onSuccess != null) {
                        onSuccess.accept(result);
                    }
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    showError("Operasi dibatalkan.");
                } catch (ExecutionException ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    showError(friendlyMessage(cause));
                }
            }
        }.execute();
    }

    private void importEmail() {
        File f = choose(JFileChooser.FILES_ONLY);
        if (f == null) return;
        Path path = f.toPath();
        if (!f.getName().toLowerCase().endsWith(".eml")) {
            showError("File harus berekstensi .eml.");
            return;
        }
        if (!Files.isRegularFile(path)) {
            showError("File tidak ditemukan atau tidak valid.");
            return;
        }
        try {
            long size = Files.size(path);
            if (size == 0) {
                showError("File email kosong.");
                return;
            }
            if (size > EmailParser.MAX_EMAIL_BYTES) {
                showError("Ukuran file melebihi batas maksimum " + (EmailParser.MAX_EMAIL_BYTES / (1024 * 1024)) + " MB.");
                return;
            }
        } catch (IOException ex) {
            showError("Gagal memeriksa file email: " + ex.getMessage());
            return;
        }

        record ImportResult(byte[] raw, String name, String analysis) { }
        runAsync("Menganalisis email...", () -> {
            byte[] data = Files.readAllBytes(path);
            EmailParser.Email parsed = EmailParser.parse(data);
            if (parsed.header("From").isEmpty()) {
                throw new IllegalArgumentException("Format email tidak valid: header From tidak ditemukan.");
            }
            return new ImportResult(data, f.getName(), PhishingAnalyzer.analyze(parsed));
        }, res -> {
            email = res.raw();
            emailName = res.name();
            verifiedEmail = null;
            verifiedCaseName = null;
            exportButton.setEnabled(false);
            emailCardValue.setText(res.name());
            packageCardValue.setText("Belum diamankan");
            packageCardValue.setForeground(TEXT_DARK);
            output.setText(res.analysis());
            output.setCaretPosition(0);
            setStatus(ACCENT_GREEN, "Email diimpor: " + res.name());
        });
    }

    private void secureEvidence() {
        if (email == null) {
            showError("Import file .eml terlebih dahulu.");
            return;
        }
        char[] password = promptPasswordIfNeeded();
        if (password == null && evidence == null) return;

        final byte[] emailCopy = email.clone();
        final String sourceName = emailName;
        runAsync("Mengamankan bukti dengan kriptografi...", () -> {
            EvidenceService svc = ensureService(password);
            return svc.secure(emailCopy, sourceName, DEFAULT_EVIDENCE_ROOT);
        }, savedDir -> {
            updateKeyCard();
            packageCardValue.setText("Tersimpan: " + savedDir.getFileName());
            packageCardValue.setForeground(ACCENT_TEAL);
            output.append("\n[OK] Bukti diamankan di:\n     " + savedDir.toAbsolutePath() + "\n");
            setStatus(ACCENT_GREEN, "Bukti diamankan: " + savedDir.getFileName());
        });
    }

    private void backupKeyStore() {
        char[] password = promptPasswordIfNeeded();
        if (password == null && keyService == null) return;

        JFileChooser c = new JFileChooser(".");
        c.setSelectedFile(new File("investigator-backup.p12"));
        if (c.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            if (password != null) Arrays.fill(password, '\0');
            return;
        }
        Path target = c.getSelectedFile().toPath();
        boolean overwrite = false;
        if (Files.exists(target)) {
            int confirm = JOptionPane.showConfirmDialog(this,
                    "File backup sudah ada. Timpa file '" + target.getFileName() + "'?",
                    "Konfirmasi Timpa File", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (confirm != JOptionPane.YES_OPTION) {
                if (password != null) Arrays.fill(password, '\0');
                return;
            }
            overwrite = true;
        }

        final boolean finalOverwrite = overwrite;
        runAsync("Membuat backup KeyStore...", () -> {
            ensureService(password);
            keyService.backup(target, finalOverwrite);
            return target.toAbsolutePath();
        }, saved -> {
            updateKeyCard();
            output.append("\n[OK] Backup KeyStore tersimpan di:\n     " + saved + "\n");
            setStatus(ACCENT_GREEN, "Backup KeyStore selesai");
        });
    }

    private void verifyPackage() {
        File d = choose(JFileChooser.DIRECTORIES_ONLY);
        if (d == null) return;
        Path dir = d.toPath();
        if (!Files.isDirectory(dir)) {
            showError("Folder paket bukti tidak valid.");
            return;
        }
        char[] password = promptPasswordIfNeeded();
        if (password == null && evidence == null) return;

        // Kosongkan status verifikasi lama sebelum memulai verifikasi baru
        verifiedEmail = null;
        verifiedCaseName = null;
        exportButton.setEnabled(false);

        record VerifyResult(byte[] plain, String report, String caseName) { }
        runAsync("Memverifikasi tanda tangan, laporan, dan bukti...", () -> {
            EvidenceService svc = ensureService(password);
            byte[] plain = svc.verify(dir);
            String report = Files.readString(dir.resolve("report.txt"));
            return new VerifyResult(plain, report, dir.getFileName().toString());
        }, res -> {
            updateKeyCard();
            verifiedEmail = res.plain();
            verifiedCaseName = res.caseName();
            exportButton.setEnabled(true);
            packageCardValue.setText("VALID: " + res.caseName());
            packageCardValue.setForeground(ACCENT_GREEN);
            output.setText("VALID: struktur paket, tanda tangan manifest, laporan, dan bukti utuh.\n"
                    + "──────────────────────────────────────────────────────────────────────\n\n"
                    + res.report());
            output.setCaretPosition(0);
            setStatus(ACCENT_GREEN, "Verifikasi berhasil: " + res.caseName() + " (siap diekspor)");
        });
    }

    private void exportVerifiedEmail() {
        if (verifiedEmail == null) {
            showError("Verifikasi paket bukti terlebih dahulu sebelum mengekspor.");
            return;
        }
        JFileChooser c = new JFileChooser(".");
        String suggested = (verifiedCaseName != null ? verifiedCaseName : "evidence") + "-decrypted.eml";
        c.setSelectedFile(new File(suggested));
        if (c.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;

        Path target = c.getSelectedFile().toPath();
        boolean overwrite = false;
        if (Files.exists(target)) {
            int confirm = JOptionPane.showConfirmDialog(this,
                    "File sudah ada. Timpa file '" + target.getFileName() + "'?",
                    "Konfirmasi Timpa File", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (confirm != JOptionPane.YES_OPTION) return;
            overwrite = true;
        }

        final byte[] data = verifiedEmail.clone();
        final boolean finalOverwrite = overwrite;
        runAsync("Mengekspor email hasil dekripsi...", () -> {
            if (finalOverwrite) {
                Files.write(target, data, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
            } else {
                Files.write(target, data, StandardOpenOption.CREATE_NEW);
            }
            return target.toAbsolutePath();
        }, saved -> {
            output.append("\n[OK] Email asli diekspor ke:\n     " + saved + "\n");
            setStatus(ACCENT_GREEN, "Email berhasil diekspor");
        });
    }

    private char[] promptPasswordIfNeeded() {
        if (evidence != null && keyService != null) return null;
        JPanel panel = new JPanel(new BorderLayout(0, 6));
        JLabel lbl = new JLabel("Masukkan password KeyStore (min. 6 karakter ASCII):");
        lbl.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
        JPasswordField field = new JPasswordField(22);
        panel.add(lbl, BorderLayout.NORTH);
        panel.add(field, BorderLayout.CENTER);
        int res = JOptionPane.showConfirmDialog(this, panel,
                "Autentikasi KeyStore PKCS12", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        char[] pass = res == JOptionPane.OK_OPTION ? field.getPassword() : null;
        field.setText("");
        return pass;
    }

    private EvidenceService ensureService(char[] password) throws Exception {
        if (evidence == null || keyService == null) {
            if (password == null) {
                throw new IllegalStateException("Password KeyStore diperlukan.");
            }
            KeyManagementService km = new KeyManagementService(DEFAULT_KEYSTORE, password);
            EvidenceService ev = new EvidenceService(km);
            this.keyService = km;
            this.evidence = ev;
        } else if (password != null) {
            Arrays.fill(password, '\0');
        }
        return evidence;
    }

    private File choose(int mode) {
        JFileChooser c = new JFileChooser(".");
        c.setFileSelectionMode(mode);
        return c.showOpenDialog(this) == JFileChooser.APPROVE_OPTION ? c.getSelectedFile() : null;
    }

    private String friendlyMessage(Throwable cause) {
        String msg = cause.getMessage();
        if (msg == null || msg.isBlank()) {
            return "Terjadi kesalahan saat memproses permintaan (" + cause.getClass().getSimpleName() + ").";
        }
        return msg;
    }

    private void showError(String message) {
        packageCardValue.setForeground(packageCardValue.getText().startsWith("VALID") ? ACCENT_GREEN : ACCENT_RED);
        setStatus(ACCENT_RED, "Gagal — periksa pesan kesalahan");
        JOptionPane.showMessageDialog(this, message, "Gagal", JOptionPane.ERROR_MESSAGE);
    }
}
