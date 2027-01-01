package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.encoder.Encode;

// Every marked line must be reported by java/taint-xss.
public class Page {
    // UNSAFE TWIN: a fully qualified project type does not inherit the trust of an import that
    // binds the same simple name to the real library.
    void fullyQualifiedProjectEncode(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(com.acme.web.Encode.forHtml(request.getParameter("a"))); // FLAG
    }

    // UNSAFE TWIN: a class of the scanned project in the spring package, called fully qualified.
    void splitPackageHtmlUtils(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(org.springframework.web.util.HtmlUtils.htmlEscape(request.getParameter("b"))); // FLAG
    }

    // UNSAFE TWIN: a class under the org.owasp. prefix that is not an encoder.
    void owaspPrefixIsNotEnough(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(org.owasp.fake.Helper.forHtml(request.getParameter("c"))); // FLAG
    }

    // The real library, by import, stays trusted next to the twins above.
    void realEncode(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("d")));
    }
}
