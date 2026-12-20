import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.FileWriter;
import javax.servlet.http.Cookie;
import java.io.PrintWriter;
import org.apache.commons.text.StringEscapeUtils;
import org.owasp.encoder.Encode;
import org.springframework.web.util.HtmlUtils;

class XssSafe {
    void owaspEncoder(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println("<h1>" + Encode.forHtml(request.getParameter("name")) + "</h1>");
        response.getWriter().println("<p title=\"" + Encode.forHtmlAttribute(request.getParameter("t")) + "\">");
    }

    void commonsText(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = StringEscapeUtils.escapeHtml4(request.getParameter("name"));
        response.getWriter().print(name);
    }

    void springHtmlUtils(HttpServletRequest request, HttpServletResponse response) throws Exception {
        PrintWriter out = response.getWriter();
        out.println(HtmlUtils.htmlEscape(request.getParameter("name")));
    }

    void esapi(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(ESAPI.encoder().encodeForHTML(request.getParameter("name")));
    }

    void constants(HttpServletResponse response) throws Exception {
        response.getWriter().println("<h1>Hello</h1>");
    }

    void replacedBeforeWrite(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        name = "anonymous";
        response.getWriter().println(name);
    }

    // A PrintWriter over a file is not a response.
    void fileWriter(HttpServletRequest request) throws Exception {
        PrintWriter log = new PrintWriter(new FileWriter("audit.log"));
        log.println(request.getParameter("name"));
    }

    // Written to the response, but nothing from the request.
    void serverSide(HttpServletResponse response, String computed) throws Exception {
        response.getWriter().println(computed);
    }

    // An encoder applied inside a helper method (or an inner class) still dominates the write.
    void encodedInHelper(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = new Encoder().encode(request.getParameter("name"));
        response.getWriter().write("Parameter value: " + bar);
    }

    void encodedInStaticHelper(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(encodeIt(request.getParameter("name")));
    }

    // Library encoders reached through an import or an ESAPI chain (the fully qualified form is
    // trusted only in a full scan: see java_xss_encoder_trust_safe/).
    void qualifiedLibraryEncoders(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = request.getParameter("name");
        response.getWriter().println(org.owasp.esapi.ESAPI.encoder().encodeForHTML(bar));
        response.getWriter().println(Encode.forHtml(bar));
    }

    // A same-file class whose encoder name hides a real encoder is judged by its body.
    void qualifiedOwnClass(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(RealEsc.escapeHtml(request.getParameter("name")));
    }

    static class RealEsc {
        static String escapeHtml(String s) {
            return HtmlUtils.htmlEscape(s);
        }
    }

    // A helper that ignores its argument returns a constant.
    void constantFromHelper(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = fixedGreeting(request.getParameter("name"));
        response.getWriter().println(bar);
    }

    // Numeric and boolean conversions cannot carry HTML markup.
    void numericAndBooleanWrites(HttpServletRequest request, HttpServletResponse response) throws Exception {
        int id = Integer.parseInt(request.getParameter("id"));
        double score = Double.parseDouble(request.getParameter("score"));
        boolean ok = request.getParameter("mode").equals("fast");
        float rand = new java.util.Random().nextFloat();
        response.getWriter().println(id);
        response.getWriter().println("Score: " + score + ", ok=" + ok + ", r=" + rand);
    }

    // Inline FileWriter PrintWriter is not a response writer.
    void inlineFileWriter(HttpServletRequest request) throws Exception {
        new PrintWriter(new FileWriter("audit.log")).println(request.getParameter("name"));
    }

    private static String encodeIt(String param) {
        return HtmlUtils.htmlEscape(param);
    }

    private static String fixedGreeting(String ignored) {
        return "hello";
    }

    private class Encoder {
        String encode(String param) {
            return ESAPI.encoder().encodeForHTML(param);
        }
    }

    // A value that cannot carry markup: a number or boolean, however it was computed, the
    // length of the input, and arithmetic on it.
    void numbers(HttpServletRequest request, HttpServletResponse response) throws Exception {
        int n = Integer.parseInt(request.getParameter("n"));
        response.getWriter().println("n=" + n);
        long total = lookup(request.getParameter("id"));
        response.getWriter().println("total=" + String.valueOf(total));
        response.getWriter().println("len=" + request.getParameter("name").length());
        response.getWriter().println(Long.toString(request.getContentLength() * 2L));
        Boolean ok = request.getParameter("flag").equals("yes");
        response.getWriter().println(ok);
        response.getWriter().println(Double.parseDouble(request.getParameter("x")) / 3);
    }

    void numericParameter(HttpServletRequest request, HttpServletResponse response, int page) throws Exception {
        response.getWriter().println("page " + page + " of " + request.getParameter("q").length());
    }

    // A value not derived from the request: a class name, a random number and a cookie the
    // servlet builds itself from them.
    void notFromTheRequest(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String who = this.getClass().getName();
        float rand = new java.util.Random().nextFloat();
        String key = Float.toString(rand).substring(2);
        Cookie c = new Cookie("remember" + who, key);
        c.setSecure(true);
        c.setPath(request.getRequestURI());
        response.addCookie(c);
        response.getWriter().println(who + " remembered " + c.getName() + " as " + c.getValue());
    }

    private static long lookup(String id) {
        return 42L;
    }

    // A same-file wrapper that carries the library's name and really encodes: it is judged by its
    // body (which encodes), and a qualified library call keeps the library-name trust.
    void ownEncoderWrapper(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(htmlEscape(request.getParameter("name")));
        response.getWriter().println(this.htmlEscape(request.getParameter("q")));
        response.getWriter().println(HtmlUtils.htmlEscape(request.getParameter("r")));
    }

    private String htmlEscape(String s) {
        return HtmlUtils.htmlEscape(s);
    }

    // A really private helper with an annotation is still read and trusted.
    void annotatedPrivateEncoder(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(escapeHtml3(request.getParameter("name")));
    }

    @SuppressWarnings("unused")
    private String escapeHtml3(String s) {
        return HtmlUtils.htmlEscape(s);
    }

    private StringEscapeUtils escaper;

    // No same-named binding in the method: the encoder-typed field vouches for the call.
    void encoderFieldWithoutBinding(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(escaper.escapeHtml4(request.getParameter("name")));
    }

    // A proved in-scope binding of an encoder type resolves to its own type.
    void provenEncoderBinding(HttpServletRequest request, HttpServletResponse response, Object o) throws Exception {
        if (o instanceof StringEscapeUtils escaper) {
            response.getWriter().println(escaper.escapeHtml4(request.getParameter("name")));
        }
    }
}
