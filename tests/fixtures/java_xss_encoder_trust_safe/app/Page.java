package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.encoder.Encode;
import org.springframework.web.util.HtmlUtils;

// The real libraries, by import and fully qualified, stay trusted.
public class Page {
    void byImport(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a")));
        response.getWriter().println(HtmlUtils.htmlEscape(request.getParameter("b")));
    }

    void fullyQualified(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(org.owasp.encoder.Encode.forHtml(request.getParameter("c")));
        response.getWriter().println(org.springframework.web.util.HtmlUtils.htmlEscape(request.getParameter("d")));
    }
}
