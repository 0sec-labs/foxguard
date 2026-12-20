package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Page {
    void write(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(org.owasp.encoder.Encode.forHtml(request.getParameter("a"))); // FLAG
    }
}
