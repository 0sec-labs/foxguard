import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

// Every line marked FLAG must be reported by java/no-path-traversal and
// nothing else may be. Each method has a guard that looks like a fix but is
// not one.
class WeakGuards {
    void noGuard(File dir, String name) throws IOException {
        File dest = new File(dir, name); // FLAG
        new FileInputStream(dest).close(); // FLAG
    }

    void guardsAnotherVariable(File dir, String name) throws IOException {
        String base = dir.getCanonicalPath();
        File dest = new File(dir, name); // FLAG
        File unrelated = new File("fixed");
        if (!unrelated.getCanonicalPath().startsWith(base)) {
            throw new IOException("outside");
        }
    }

    void guardDoesNotExit(File dir, String name) throws IOException {
        String base = dir.getCanonicalPath();
        File dest = new File(dir, name); // FLAG
        if (!dest.getCanonicalPath().startsWith(base)) {
            System.err.println("outside the target directory");
        }
    }

    void guardResultIgnored(File dir, String name) throws IOException {
        String base = dir.getCanonicalPath();
        File dest = new File(dir, name); // FLAG
        boolean inside = dest.getCanonicalPath().startsWith(base);
    }

    void dotDotStringCheck(File dir, String name) throws IOException {
        File dest = new File(dir, name); // FLAG
        if (name.contains("..")) {
            throw new IOException("outside");
        }
    }

    void absolutePathIsNotCanonical(File dir, String name) throws IOException {
        File dest = new File(dir, name); // FLAG
        if (!dest.getAbsolutePath().startsWith(dir.getAbsolutePath())) {
            throw new IOException("outside");
        }
    }

    void extraConditionOnTheExit(File dir, String name, boolean strict) throws IOException {
        String base = dir.getCanonicalPath();
        File dest = new File(dir, name); // FLAG
        if (!dest.getCanonicalPath().startsWith(base) && strict) {
            throw new IOException("outside");
        }
    }

    void invertedTest(File dir, String name) throws IOException {
        String base = dir.getCanonicalPath();
        File dest = new File(dir, name); // FLAG
        if (dest.getCanonicalPath().startsWith(base)) {
            throw new IOException("inside");
        }
    }

    void pathUsedBeforeTheCheck(File dir, String name) throws IOException {
        String base = dir.getCanonicalPath();
        File dest = new File(dir, name); // FLAG
        dest.getParentFile().mkdirs();
        if (!dest.getCanonicalPath().startsWith(base)) {
            throw new IOException("outside");
        }
    }

    void exceptionSwallowed(File dest, File dir) throws IOException {
        String base = dir.getCanonicalPath();
        try {
            if (!dest.getCanonicalPath().startsWith(base)) {
                throw new IOException("outside");
            }
        } catch (IOException ignored) {
            // fall through
        }
        new FileInputStream(dest).close(); // FLAG
    }

    void comparesWithItself(File dir, String name) throws IOException {
        File dest = new File(dir, name); // FLAG
        if (!dest.getCanonicalPath().startsWith(dest.getCanonicalPath())) {
            throw new IOException("outside");
        }
    }

    void baseNotCanonical(File dir, String name) throws IOException {
        File dest = new File(dir, name); // FLAG
        if (!dest.getCanonicalPath().startsWith(dir.getPath())) {
            throw new IOException("outside");
        }
    }

    void reassigned(File dir, String name, String other) throws IOException {
        String base = dir.getCanonicalPath();
        File dest = new File(dir, name); // FLAG
        if (!dest.getCanonicalPath().startsWith(base)) {
            throw new IOException("outside");
        }
        dest = new File(dir, other); // FLAG
        new FileInputStream(dest).close(); // FLAG
    }

    void guardOnlyOnOneBranch(File dest, File dir, boolean check) throws IOException {
        String base = dir.getCanonicalPath();
        if (check) {
            if (!dest.getCanonicalPath().startsWith(base)) {
                throw new IOException("outside");
            }
        }
        new FileInputStream(dest).close(); // FLAG
    }

    void siblingDirectoryPrefix(File dir, String name) throws IOException {
        String base = dir.getCanonicalPath();
        File dest = new File(dir, name); // FLAG
        if (!dest.getCanonicalPath().startsWith(base)) {
            throw new IOException("outside");
        }
    }

    // normalize() is lexical: a symlink inside the destination still escapes.
    void lexicalNormalizeOnly(File dir, String name) throws IOException {
        File dest = new File(dir, name); // FLAG
        if (!dest.toPath().normalize().startsWith(dir.toPath().toAbsolutePath().normalize())) {
            throw new IOException("outside");
        }
    }

    void pathsGetNormalizeOnly(String base, String name, Path root) throws IOException {
        Path p = Paths.get(base, name); // FLAG
        if (!p.normalize().startsWith(root.normalize())) {
            throw new IOException("outside");
        }
    }

    void guardAfterTheUse(File dest, File dir) throws IOException {
        String base = dir.getCanonicalPath();
        new FileInputStream(dest).close(); // FLAG
        if (!dest.getCanonicalPath().startsWith(base)) {
            throw new IOException("outside");
        }
    }

    void breakLeavesOnlyTheSwitch(File dir, List<String> names, int mode) throws IOException {
        String base = dir.getCanonicalPath();
        for (String name : names) {
            File dest = new File(dir, name); // FLAG
            switch (mode) {
                case 1:
                    if (!dest.getCanonicalPath().startsWith(base)) {
                        break;
                    }
                    break;
                default:
                    break;
            }
            new FileInputStream(dest).close(); // FLAG
        }
    }

    void pathNormalizedButNotChecked(String base, String name) throws IOException {
        Path p = Paths.get(base, name); // FLAG
        Path n = p.normalize();
    }
}
