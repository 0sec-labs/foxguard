import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

// Nothing in this file may be reported by java/no-path-traversal: every
// path is checked by a containment test that fails closed before it is used.
class StrongGuards {
    void canonicalWithSeparator(File dir, String name) throws IOException {
        File dest = new File(dir, name);
        String destPath = dest.getCanonicalPath();
        String dirPath = dir.getCanonicalPath();
        if (!destPath.startsWith(dirPath + File.separator)) {
            throw new IOException("outside the target directory");
        }
        new FileInputStream(dest).close();
    }

    void canonicalInline(File dir, String name) throws IOException {
        File dest = new File(dir, name);
        if (!dest.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {
            throw new IOException("outside the target directory");
        }
    }

    void returnsInstead(File dir, String name) throws IOException {
        File dest = new File(dir, name);
        if (!dest.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separatorChar)) {
            return;
        }
        new FileInputStream(dest).close();
    }

    void continuesInLoop(File dir, List<String> names) throws IOException {
        String base = dir.getCanonicalPath() + File.separator;
        for (String name : names) {
            File dest = new File(dir, name);
            if (!dest.getCanonicalPath().startsWith(base)) {
                continue;
            }
            new FileInputStream(dest).close();
        }
    }

    void logsThenThrows(File dir, String name) throws IOException {
        File dest = new File(dir, name);
        if (!dest.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {
            System.err.println("rejected " + name);
            throw new IOException("outside the target directory");
        }
    }

    void otherConditionOrdered(File dir, String name) throws IOException {
        File dest = new File(dir, name);
        if (!dest.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator) || dest.isDirectory()) {
            throw new IOException("rejected");
        }
    }

    void pathNormalized(File dir, String name) throws IOException {
        File dest = new File(dir, name);
        Path target = dest.toPath().toRealPath();
        Path root = dir.toPath().toRealPath();
        if (!target.startsWith(root)) {
            throw new IOException("outside the target directory");
        }
    }

    void pathsGet(String base, String name, Path root) throws IOException {
        Path p = Paths.get(base, name);
        if (!p.toRealPath().startsWith(root.toRealPath())) {
            throw new IOException("outside the target directory");
        }
    }

    void realPath(File dir, String name) throws IOException {
        File dest = new File(dir, name);
        if (!dest.toPath().toRealPath().startsWith(dir.toPath().toRealPath())) {
            throw new IOException("outside the target directory");
        }
    }

    void pureReadsBeforeTheCheck(File dir, String name) throws IOException {
        File dest = new File(dir, name);
        String shown = dest.getName() + " in " + dest.getPath();
        if (!dest.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {
            throw new IOException(shown);
        }
    }

    void usesTheCheckedParameter(File dest, File dir) throws IOException {
        String base = dir.getCanonicalPath() + File.separator;
        if (!dest.getCanonicalPath().startsWith(base)) {
            throw new IOException("outside the target directory");
        }
        new FileInputStream(dest).close();
    }

    void usesOnlyWhereContained(File dest, File dir) throws IOException {
        String base = dir.getCanonicalPath() + File.separator;
        if (dest.getCanonicalPath().startsWith(base)) {
            new FileInputStream(dest).close();
        }
    }

    void elseBranchIsTheContainedOne(File dest, File dir) throws IOException {
        String base = dir.getCanonicalPath() + File.separator;
        if (!dest.getCanonicalPath().startsWith(base)) {
            System.err.println("skipped");
        } else {
            new FileInputStream(dest).close();
        }
    }

    void guardInEnclosingBlock(File dest, File dir, boolean verbose) throws IOException {
        String base = dir.getCanonicalPath() + File.separator;
        if (!dest.getCanonicalPath().startsWith(base)) {
            throw new IOException("outside the target directory");
        }
        if (verbose) {
            System.err.println("reading");
            new FileInputStream(dest).close();
        }
    }
}
