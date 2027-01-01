package app;

import javax.servlet.http.HttpServletRequest;
import org.owasp.encoder.Encode;
import javax.servlet.http.HttpServletResponse;

public class Page {
    void write(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a")));
    }
}
