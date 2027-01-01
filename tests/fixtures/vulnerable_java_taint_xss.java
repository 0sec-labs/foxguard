import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.PrintWriter;
import org.apache.commons.text.StringEscapeUtils;
import org.owasp.encoder.Encode;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.util.HtmlUtils;
import com.acme.Strings;

class XssVulnerable {
    void direct(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println("<h1>Hello " + request.getParameter("name") + "</h1>");
    }

    void viaWriterVariable(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        PrintWriter out = response.getWriter();
        out.print(name);
    }

    void viaOutputStream(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getOutputStream().print(request.getHeader("X-Name"));
    }

    void printfFormat(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().printf("<p>%s</p>", request.getParameter("q"));
    }

    void springParam(@RequestParam String q, HttpServletResponse response) throws Exception {
        response.getWriter().write("<b>" + q + "</b>");
    }

    // UNSAFE TWIN of the encoder fixtures: the encoder's result is thrown away.
    void encoderResultDiscarded(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        Encode.forHtml(name);
        response.getWriter().println(name);
    }

    // UNSAFE TWIN: the encoded value is replaced by the raw one.
    void encodedThenReassigned(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String raw = request.getParameter("name");
        String name = Encode.forHtml(raw);
        name = raw;
        response.getWriter().println(name);
    }

    // UNSAFE TWIN: the encoded copy is written, but so is the raw value.
    void encodedAndRaw(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String raw = request.getParameter("name");
        response.getWriter().println(Encode.forHtml(raw) + raw);
    }

    // UNSAFE TWIN: encoders for another context do not make HTML safe.
    void wrongEncoders(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        response.getWriter().println(Encode.forUriComponent(name));
        response.getWriter().println(StringEscapeUtils.escapeJava(name));
        response.getWriter().println(StringEscapeUtils.escapeCsv(name));
    }

    // UNSAFE TWIN: unescape reverses the encoding.
    void unescaped(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        response.getWriter().println(HtmlUtils.htmlUnescape(name));
        response.getWriter().println(StringEscapeUtils.unescapeHtml4(name));
    }

    // UNSAFE TWIN of the file-writer exclusion: a writer of unknown origin (a
    // parameter) may be the response, so it is still a sink.
    void writerParameter(HttpServletRequest request, PrintWriter out) {
        out.println(request.getParameter("name"));
    }

    // UNSAFE TWIN of the helper rules: a helper that returns the value raw, or encodes it for
    // another context, is not a sanitiser.
    void rawHelper(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = passThrough(request.getParameter("name"));
        response.getWriter().println(bar);
    }

    void wrongEncoderHelper(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(uriEncoded(request.getParameter("name")));
    }

    private static String passThrough(String param) {
        return param.trim();
    }

    private static String uriEncoded(String param) {
        return Encode.forUriComponent(param);
    }

    // UNSAFE TWINS of the numbers-and-constants rules: a cookie built from request data, a
    // cookie whose value is set (or can be set by a helper) from request data, a buffer filled
    // from the request, a project method that merely shares a name with a JDK accessor, and an
    // untyped holder of a request string.
    void cookieFromRequest(HttpServletRequest request, HttpServletResponse response) throws Exception {
        Cookie c = new Cookie("lang", request.getParameter("lang"));
        response.getWriter().println("lang: " + c.getValue());
    }

    void cookieValueSet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        Cookie c = new Cookie("lang", "en");
        c.setValue(request.getParameter("lang"));
        response.getWriter().println("lang: " + c.getValue());
    }

    void cookieFilledByHelper(HttpServletRequest request, HttpServletResponse response) throws Exception {
        Cookie c = new Cookie("lang", "en");
        fill(c, request);
        response.getWriter().println("lang: " + c.getValue());
    }

    void bufferFilledFromRequest(HttpServletRequest request, HttpServletResponse response) throws Exception {
        char[] buf = new char[1024];
        int n;
        java.io.Reader in = request.getReader();
        while ((n = in.read(buf)) != -1) {
            response.getWriter().write(buf, 0, n);
        }
    }

    void sameNameAsJdkAccessor(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(this.length(request.getParameter("name")));
    }

    void untypedHolder(HttpServletRequest request, HttpServletResponse response) throws Exception {
        Object holder = request.getParameter("name");
        response.getWriter().println(holder);
    }

    String length(String s) {
        return s;
    }

    private static void fill(Cookie c, HttpServletRequest request) {
        c.setValue(request.getParameter("lang"));
    }

    // UNSAFE TWINS of the writer-receiver rule: a writer built around the response stream or
    // writer is still the response, directly, nested or through a local.
    void wrappedStream(HttpServletRequest request, HttpServletResponse response) throws Exception {
        new PrintWriter(response.getOutputStream()).print(request.getParameter("name"));
    }

    void nestedWrappers(HttpServletRequest request, HttpServletResponse response) throws Exception {
        new PrintWriter(new java.io.OutputStreamWriter(response.getOutputStream())).println(request.getParameter("name"));
    }

    void wrappedLocal(HttpServletRequest request, HttpServletResponse response) throws Exception {
        PrintWriter base = response.getWriter();
        new PrintWriter(base).println(request.getParameter("name"));
    }

    // UNSAFE TWIN of the primitive-accessor rule: a project method that shares the name of a JDK
    // accessor may return the text it was given.
    void contains(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(this.contains(request.getParameter("name")));
    }

    String contains(String s) {
        return s;
    }

    // UNSAFE TWIN of the HTML-encoder rule: a same-file method named like an encoder may return
    // its input unchanged instead of encoding it.
    void sameFileFakeEncoder(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(escapeHtml(request.getParameter("name")));
    }

    String escapeHtml(String s) {
        return s;
    }

    // UNSAFE TWIN: an unqualified call to a same-file method that carries a library's name but
    // returns its input unchanged is judged by its body, not trusted by name.
    void sameFileFakeHtmlEscape(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(htmlEscape(request.getParameter("name")));
    }

    private String htmlEscape(String s) {
        return s;
    }

    // UNSAFE TWIN: a QUALIFIED call to an encoder-named method of a same-file class that returns
    // its input is judged by its body, not trusted by name.
    void qualifiedFakeEncoder(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Esc.escapeHtml(request.getParameter("name")));
    }

    static class Esc {
        static String escapeHtml(String s) {
            return s;
        }
    }

    // UNSAFE TWIN: an encoder name on a class that is not a known encoder library (a package
    // outside the libraries, an import from the project).
    void qualifiedUnknownLibrary(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = request.getParameter("name");
        response.getWriter().println(org.example.helpers.Utils.encodeForHTML(bar));
        response.getWriter().println(Strings.escapeHtml4(bar));
    }

    private StringEscapeUtils utils;

    // UNSAFE TWIN: a pattern variable of a project type shadows the encoder-typed field.
    void patternShadowsEncoderField(HttpServletRequest request, HttpServletResponse response, Object o) throws Exception {
        if (o instanceof Strings utils) {
            response.getWriter().println(utils.escapeHtml4(request.getParameter("name")));
        }
    }

    // UNSAFE TWIN: the word private in an annotation argument does not make the helper
    // non-overridable, so its body is not trusted and the call is reported.
    void annotatedOverridableEncoder(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(encodeForHTML(request.getParameter("name")));
    }

    @SuppressWarnings("private static final")
    String encodeForHTML(String s) {
        return HtmlUtils.htmlEscape(s);
    }

    private StringEscapeUtils escaperField;

    // UNSAFE TWIN: a do-while negated pattern the scope proofs do not cover shadows the
    // encoder-typed field, so the field's type must not vouch for the call.
    void doWhilePatternShadowsEncoder(HttpServletRequest request, HttpServletResponse response, Object o) throws Exception {
        do {
            o = null;
        } while (!(o instanceof Strings escaperField));
        response.getWriter().println(escaperField.escapeHtml4(request.getParameter("name")));
    }
}
