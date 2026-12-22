import java.nio.file.*;
import java.util.regex.*;
import phishtrace.service.*;

/** Menilai analyzer pada dataset/phishing dan dataset/legit. Ambang default 30. */
public class Evaluate {
    public static void main(String[] args) throws Exception {
        int threshold = args.length > 0 ? Integer.parseInt(args[0]) : 30;
        int[] flagged = new int[2], total = new int[2];
        String[] folders = {"dataset/phishing", "dataset/legit"};
        for (int i = 0; i < 2; i++) {
            try (var files = Files.newDirectoryStream(Path.of(folders[i]), "*.eml")) {
                for (Path f : files) {
                    Matcher m = Pattern.compile("Suspicion score: (\\d+)")
                            .matcher(PhishingAnalyzer.analyze(EmailParser.parse(Files.readAllBytes(f))));
                    m.find();
                    total[i]++;
                    if (Integer.parseInt(m.group(1)) >= threshold) flagged[i]++;
                }
            }
        }
        int tp = flagged[0], fp = flagged[1], fn = total[0] - tp, tn = total[1] - fp;
        System.out.printf("Ambang %d | TP=%d FP=%d FN=%d TN=%d%n", threshold, tp, fp, fn, tn);
        System.out.printf("Precision=%.3f Recall=%.3f FPR=%.3f%n",
                (double) tp / (tp + fp), (double) tp / total[0], (double) fp / total[1]);
    }
}
