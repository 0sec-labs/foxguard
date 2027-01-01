import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.Writer;
import java.net.URL;
import java.util.List;
import javax.servlet.http.HttpServletResponse;

// Nothing in this file may be reported by java/no-path-traversal,
// java/no-ssrf or java/no-xss: the values are fixed in source, derived from an
// existing location, or the writer is not the HTTP response.
class SafePatternSinks {
    static final String CONFIG_NAME = "config.xml";

    void paths(File dir) throws IOException {
        new File(dir, "config.xml").delete();
        new File(dir, CONFIG_NAME).delete();
        new File(dir, "conf/" + CONFIG_NAME).delete();
        new File(System.getProperty("user.home")).delete();
        new File(System.getProperty("java.io.tmpdir") + "/cache").delete();
    }

    void urls(File dir) throws IOException {
        URL fixedBase = new URL("http://internal.example/");
        File fixedFile = new File("/srv/static");
        new URL(fixedBase, "relative/path").openStream();
        new URL(fixedBase, CONFIG_NAME).openStream();
        new URL(fixedBase.toString() + "&part=1").openStream();
        new URL(fixedFile.toURI().toString()).openStream();
        new URL("http://internal.example/health").openStream();
    }

    void fileWriters(File target, String x, List<String> items) throws IOException {
        Writer out = new FileWriter(target);
        out.write(x);
        PrintWriter pw = new PrintWriter(target);
        pw.println(x);
        PrintWriter writer = new PrintWriter(System.out);
        writer.print(x);
    }

    void numbers(HttpServletResponse response, int n, List<String> counted, String text)
            throws IOException {
        response.getWriter().println("length=" + text.length());
        response.getWriter().write(Integer.toString(n));
        response.getWriter().println("count=" + counted.size());
        response.getWriter().println("<p>" + Long.toHexString(n) + "</p>");
    }
}
