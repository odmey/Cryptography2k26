package phishtrace.ui;

import java.awt.*;
import java.io.File;
import java.io.IOException;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;
import javax.swing.*;
import phishtrace.crypto.KeyManagementService;
import phishtrace.service.*;

public class MainFrame extends JFrame {
    private static final Path DEFAULT_KEYSTORE = Path.of("keystore", "investigator.p12");
    private static final Path DEFAULT_EVIDENCE_ROOT = Path.of("evidence");

    private final JTextArea output = new JTextArea();
    private final JLabel statusLabel = new JLabel("Siap");
    private final List<JButton> actionButtons = new ArrayList<>();
    private final JButton exportButton = new JButton("Ekspor Email");

    private byte[] email;
    private String emailName;
    private byte[] verifiedEmail;
    private String verifiedCaseName;
    private KeyManagementService keyService;
    private EvidenceService evidence;

    private interface Task<T> { T run() throws Exception; }

    public MainFrame() {
        super("PhishTrace");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setSize(880, 560);
        setLocationRelativeTo(null);

        output.setEditable(false);
        output.setLineWrap(true);
        output.setWrapStyleWord(true);
        output.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        add(bar, BorderLayout.NORTH);
        add(new JScrollPane(output), BorderLayout.CENTER);

        JPanel footer = new JPanel(new BorderLayout());
        footer.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        footer.add(statusLabel, BorderLayout.WEST);
        add(footer, BorderLayout.SOUTH);

        addButton(bar, "Import .eml", this::importEmail);
        addButton(bar, "Amankan Bukti", this::secureEvidence);
        addButton(bar, "Backup KeyStore", this::backupKeyStore);
        addButton(bar, "Verifikasi Paket", this::verifyPackage);

        exportButton.setEnabled(false);
        exportButton.addActionListener(e -> exportVerifiedEmail());
        bar.add(exportButton);
    }

    private void addButton(JPanel bar, String label, Runnable action) {
        JButton b = new JButton(label);
        b.addActionListener(e -> action.run());
        actionButtons.add(b);
        bar.add(b);
    }

    private void setBusy(boolean busy, String message) {
        setCursor(Cursor.getPredefinedCursor(busy ? Cursor.WAIT_CURSOR : Cursor.DEFAULT_CURSOR));
        statusLabel.setText(message);
        for (JButton b : actionButtons) {
            b.setEnabled(!busy);
        }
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
            output.setText(res.analysis());
            statusLabel.setText("Email diimpor: " + res.name());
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
            output.append("\nBukti disimpan di: " + savedDir.toAbsolutePath() + "\n");
            statusLabel.setText("Bukti diamankan: " + savedDir.getFileName());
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
            output.append("\nBackup KeyStore tersimpan: " + saved + "\n");
            statusLabel.setText("Backup selesai");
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
            verifiedEmail = res.plain();
            verifiedCaseName = res.caseName();
            exportButton.setEnabled(true);
            output.setText("VALID: struktur paket, tanda tangan manifest, laporan, dan bukti utuh.\n\n" + res.report());
            statusLabel.setText("Verifikasi berhasil: " + res.caseName() + " (siap diekspor)");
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
            output.append("\nEmail asli diekspor ke: " + saved + "\n");
            statusLabel.setText("Email berhasil diekspor");
        });
    }

    private char[] promptPasswordIfNeeded() {
        if (evidence != null && keyService != null) return null;
        JPasswordField field = new JPasswordField();
        int res = JOptionPane.showConfirmDialog(this, field,
                "Password KeyStore (min. 6 karakter ASCII)", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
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
        statusLabel.setText("Gagal");
        JOptionPane.showMessageDialog(this, message, "Gagal", JOptionPane.ERROR_MESSAGE);
    }
}
