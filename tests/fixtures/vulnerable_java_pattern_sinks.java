import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.net.URL;
import java.util.List;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.jsp.JspWriter;

// Every line marked FLAG must be reported by the rule named in the marker
// comment (java/no-path-traversal, java/no-ssrf or java/no-xss).
class PatternSinks {
    record Pair(Note first, Object second) { }

    static class NoteResource implements AutoCloseable {
        String size() {
            return "<script>";
        }

        public void close() { }
    }

    static class NoteException extends RuntimeException {
        String size() {
            return "<script>";
        }
    }

    void paths(File dir, String name, String path) throws IOException {
        new File(dir, name).delete(); // FLAG
        new File("/srv/data", name).delete(); // FLAG
        new File(path).delete(); // FLAG
        new FileInputStream(path).close(); // FLAG
    }

    void urls(URL base, String spec, String address, String prefix) throws IOException {
        new URL(address).openStream(); // FLAG
        new URL(base, spec).openStream(); // FLAG
        new URL("http://internal.example/", spec).openStream(); // FLAG
        new URL(prefix + spec).openStream(); // FLAG
    }

    void writes(HttpServletResponse response, String x) throws IOException {
        response.getWriter().write(x); // FLAG
        PrintWriter writer = response.getWriter();
        writer.println(x); // FLAG
        PrintWriter pw = new PrintWriter(response.getOutputStream());
        pw.print("<b>" + x); // FLAG
    }

    void uppercaseParameter(String USER_PATH, String REMOTE_URL) throws IOException {
        new FileInputStream(USER_PATH).close(); // FLAG
        new URL(REMOTE_URL).openStream(); // FLAG
    }

    void callerControlledBases(URL base, URL existing, File file, String host) throws IOException {
        new URL(base, "relative/path").openStream(); // FLAG
        new URL(existing.toString() + "&part=1").openStream(); // FLAG
        new URL(file.toURI().toString()).openStream(); // FLAG
        URL fromParameter = new URL(host); // FLAG
        new URL(fromParameter, "x").openStream(); // FLAG
        URL reassigned = new URL("http://internal.example/");
        reassigned = new URL(host); // FLAG
        new URL(reassigned.toString() + "&a=1").openStream(); // FLAG
    }

    void dynamicHost(String requestHost) throws IOException {
        new URL("http", requestHost, 80, "/").openStream(); // FLAG
    }

    static class Note {
        String size() {
            return "<script>";
        }

        String length() {
            return "<script>";
        }
    }

    void customZeroArgMethods(HttpServletResponse response, Note note) throws IOException {
        response.getWriter().println(note.size()); // FLAG
        response.getWriter().println("<p>" + note.length()); // FLAG
    }

    void noteItems(HttpServletResponse response, Note items) throws IOException {
        response.getWriter().println(items.size()); // FLAG
    }

    void listItems(HttpServletResponse response, List<String> items) throws IOException {
        response.getWriter().println(items.size()); // FLAG
    }

    void counted_p1(HttpServletResponse response, List<String> p1) throws IOException {
        response.getWriter().println(p1.size()); // FLAG
    }

    void counted_p2(HttpServletResponse response, List<String> p2) throws IOException {
        response.getWriter().println(p2.size()); // FLAG
    }

    void counted_p3(HttpServletResponse response, List<String> p3) throws IOException {
        response.getWriter().println(p3.size()); // FLAG
    }

    void counted_p4(HttpServletResponse response, List<String> p4) throws IOException {
        response.getWriter().println(p4.size()); // FLAG
    }

    void counted_p5(HttpServletResponse response, List<String> p5) throws IOException {
        response.getWriter().println(p5.size()); // FLAG
    }

    void counted_p6(HttpServletResponse response, List<String> p6) throws IOException {
        response.getWriter().println(p6.size()); // FLAG
    }

    void counted_p7(HttpServletResponse response, List<String> p7) throws IOException {
        response.getWriter().println(p7.size()); // FLAG
    }

    void counted_p8(HttpServletResponse response, List<String> p8) throws IOException {
        response.getWriter().println(p8.size()); // FLAG
    }

    // Binding forms that reuse a name declared (as a JDK list) elsewhere in the file.
    void patternInstanceof(HttpServletResponse response, Object o) throws IOException {
        if (o instanceof Note p1) {
            response.getWriter().println(p1.size()); // FLAG
        }
    }

    void patternSwitch(HttpServletResponse response, Object o) throws IOException {
        switch (o) {
            case Note p2 -> response.getWriter().println(p2.size()); // FLAG
            default -> { }
        }
    }

    void patternRecord(HttpServletResponse response, Object o) throws IOException {
        if (o instanceof Pair(Note p3, var other)) {
            response.getWriter().println(p3.size()); // FLAG
        }
    }

    void patternWithAnd(HttpServletResponse response, Object o, boolean on) throws IOException {
        if (o instanceof Note p4 && on) {
            response.getWriter().println(p4.size()); // FLAG
        }
    }

    void patternForEach(HttpServletResponse response, List<Note> notes) throws IOException {
        for (Note p5 : notes) {
            response.getWriter().println(p5.size()); // FLAG
        }
    }

    void patternResource(HttpServletResponse response) throws Exception {
        try (NoteResource p6 = new NoteResource()) {
            response.getWriter().println(p6.size()); // FLAG
        }
    }

    void patternCatch(HttpServletResponse response) throws IOException {
        try {
            response.flushBuffer();
        } catch (NoteException p7) {
            response.getWriter().println(p7.size()); // FLAG
        }
    }

    void patternLambda(HttpServletResponse response, List<Note> notes) throws IOException {
        notes.forEach(p8 -> response.getWriter().println(p8.size())); // FLAG
    }

    void jsp(JspWriter out, String x) throws IOException {
        out.print(x); // FLAG
    }
}
